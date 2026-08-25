import requests
import configparser
import sys
import logging
from pathlib import Path
from scapy.all import IP, UDP, ICMP, sr1
import ipaddress
import argparse
import os

# RFC ranges that indicate NAT layers
PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]
CGNAT_RANGE = ipaddress.ip_network("100.64.0.0/10")  # ISP CGNAT range (RFC 6598)

TARGET = "8.8.8.8"  # Public IP to trace toward
MAX_HOPS = 30

def classify_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip in CGNAT_RANGE:
            return "CGNAT"
        for net in PRIVATE_RANGES:
            if ip in net:
                return "PRIVATE"
        return "PUBLIC"
    except ValueError:
        return "UNKNOWN"

def traceroute_nat_check(target=TARGET, max_hops=MAX_HOPS):
    logger.info(f"Tracing route to {target}, checking for CGNAT / double-NAT...\n")

    found_private = []
    found_cgnat = []
    first_public_hop = None

    for ttl in range(1, max_hops + 1):
        # Send UDP packet with increasing TTL — routers reply with ICMP Time Exceeded
        pkt = IP(dst=target, ttl=ttl) / UDP(dport=33434)
        reply = sr1(pkt, verbose=0, timeout=2)

        if reply is None:
            logger.info(f"  Hop {ttl:2d}: * (no response)")
            continue

        hop_ip = reply.src
        kind = classify_ip(hop_ip)

        logger.info(f"  Hop {ttl:2d}: {hop_ip:<18} [{kind}]")

        if kind == "CGNAT":
            found_cgnat.append(hop_ip)
        elif kind == "PRIVATE":
            found_private.append(hop_ip)
        elif kind == "PUBLIC" and first_public_hop is None:
            first_public_hop = hop_ip

        # Stop once we've reached the target
        if hop_ip == "8.8.8.8":
            break

    if found_cgnat:
        message = f"""CGNAT DETECTED — ISP is NAT-ing you
    CGNAT hops: {', '.join(found_cgnat)}
    You do NOT have a unique public IP."""
        logger.info(message)
        logger.error("Found CGNAT. We cannot use public IP address for DNS.")
        sys.exit(1)
    elif len(found_private) > 1:
        message = f"""DOUBLE-NAT DETECTED
    Private hops: {', '.join(found_private)}
    You have multiple NAT layers (e.g., router + ISP router)."""
        logger.info(message)
    elif len(found_private) == 1:
        message = f"""Single NAT only
    Private hop: {found_private[0]}"""
        logger.info(message)
    else:
        logger.info("No NAT detected — you may have a direct public IP")

    if first_public_hop:
        logger.info(f"\n   First public hop: {first_public_hop}")

def is_valid_file(arg):
    if not os.path.isfile(arg):
        raise argparse.ArgumentTypeError(f"The file {arg} does not exist.")
    else:
        return arg

def main():
    cf_config_path = Path.home() / '.config' / '.cloudfare' / 'config'
    parser = argparse.ArgumentParser(description="Script to update A record in Cloudfare DNS",
                                     formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument('-c','--config',
                        help="Cloudfare ini config file",
                        type=is_valid_file,
                        default=cf_config_path)
    parser.add_argument('--logfile',help="File path to log output.",default="/var/log/cf-update.log")
    parser.add_argument('-d','--debug',help="Enables debug logging",action="store_true")
    parser.add_argument('--dryrun',help="Only do gets, but do not patch any records.",action="store_true")
    args = parser.parse_args()

    if args.debug:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s %(levelname)s %(message)s",
            filename=args.logfile
        )
    else:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
            filename=args.logfile
        ) 
        
    global logger
    logger = logging.getLogger(__name__)

    # First, check if ISP uses CGNAT.
    traceroute_nat_check()

    # Parse the config file for Cloudfare details
    cf_config = configparser.ConfigParser()
    parsed_file = cf_config.read(args.config)

    try:
        if not parsed_file:
            raise FileNotFoundError(f"Config file not found: {cf_config_path}")
        API_KEY = cf_config["default"]["api-key"]
        ZONE_ID = cf_config["default"]["zone-id"]
        URL = cf_config["default"]["url"]

    except Exception as e:
        logger.error(f"Error: {e}")
        sys.exit(1)

    logger.info(f"Checking for existing DNS records matching {URL}")
    # Get the existing DNS records that match the Cloudfare config
    headers = {'Authorization': f"Bearer {API_KEY}",
               'Content-Type': 'application/json'
               }
    params={"type": "A", "name": URL}
    request_url=f"https://api.cloudflare.com/client/v4/zones/{ZONE_ID}/dns_records/"

    response = requests.get(request_url,headers=headers,params=params)
    data=response.json()

    if data['success']:
        records = data["result"]
        if records[0]["name"] == URL:
            record_id = records[0]["id"]
            record_content = records[0]["content"]
            logger.info(f"Found A record in Cloudfare matching {records[0]["name"]}")
            logger.info(f"ID: {record_id}")
            logger.info(f"Record IP: {record_content}")
        else:
            # If a record wasn't found that matched the existing Name, we cannot update it
            logger.error(f"Did not find matching A record for {URL}")
            logger.error(f"Response: {data}")
            sys.exit(1)
    
    # Check if the IP matches. Then we do not have to update anything
    logger.info("Getting the public IP for this server")
    public_ip = requests.get('https://api.ipify.org').content.decode('utf8')
    logger.info(f"The current public IP is {public_ip}")

    if public_ip == record_content:
        logger.info("The existing A record matches the current public IP, so there is no need to update the A record.")
        sys.exit(0)

    logger.info(f"The existing A record ({record_content}) does not match the current public IP address ({public_ip}).")
    logger.info(f"Patching the IP address with new value: {public_ip}")

    # Update the record if not dryrun
    if not args.dryrun:
        payload={
            "content": public_ip
        }
        request_url=f"https://api.cloudflare.com/client/v4/zones/{ZONE_ID}/dns_records/{record_id}"
        response = requests.patch(request_url, json=payload, headers=headers)

        if response.status_code != 200:
            logger.error(f"Error: Response code {response.status_code}, expected 200.")
            logger.error(f"Error message: {response.text}")
            sys.exit(1)
    else:
        logger.info("Skipping actual patching with --dryrun")
    # Check that record is updated in Cloudfare
    request_url=f"https://api.cloudflare.com/client/v4/zones/{ZONE_ID}/dns_records/{record_id}"
    response = requests.get(request_url, headers=headers)
    data = response.json()
    if data['success']:
        if data['result']['content'] == public_ip:
            logger.info(f"Successfully updated the IP to {public_ip}!")
        else:
            logger.error(f"The IP is now {data['result']['content']}, not {public_ip} as expected.")
            sys.exit(1)
    else:
        logger.error("The IP update failed.")
        logger.error(f"Response: {data}")

if __name__ == "__main__":
    main()
