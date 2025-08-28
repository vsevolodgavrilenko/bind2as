#!/usr/bin/env python3
import sys
import re
import socket
import ipwhois
from ipwhois import IPWhois
from typing import List, Tuple
import concurrent.futures

def parse_zone_dump(zone_data: str) -> List[Tuple[str, str]]:
    """Парсит дамп зоны BIND и извлекает CNAME записи"""
    cname_records = []
    lines = zone_data.split('\n')
    
    for line in lines:
        line = line.strip()
        if not line or line.startswith(';') or line.startswith('$'):
            continue
            
        parts = re.split(r'\s+', line)
        if len(parts) < 5:
            continue
            
        if parts[3] == 'IN' and parts[4] == 'CNAME':
            hostname = parts[0].rstrip('.')
            cname_target = parts[5].rstrip('.')
            cname_records.append((hostname, cname_target))
    
    return cname_records

def resolve_cname_to_ip(cname_target: str) -> List[str]:
    """Резолвит CNAME в IP адреса"""
    try:
        ip_addresses = []
        addr_info = socket.getaddrinfo(cname_target, 0, socket.AF_INET)
        for info in addr_info:
            ip = info[4][0]
            if ip not in ip_addresses:
                ip_addresses.append(ip)
        return ip_addresses
    except:
        return []

def get_asn_info_ipwhois(ip: str) -> Tuple[str, str, str, str]:
    """Получает информацию об ASN используя ipwhois библиотеку"""
    try:
        obj = IPWhois(ip)
        results = obj.lookup_rdap()
        
        asn = results.get('asn', '')
        asn_description = results.get('asn_description', '')
        
        # Получаем CIDR из сетевой информации
        cidr = ''
        if 'network' in results:
            cidr = results['network'].get('cidr', '')
        
        # Форматируем ASN
        if asn and not asn.startswith('AS'):
            asn = f"AS{asn}"
            
        return (ip, cidr, asn, asn_description)
        
    except Exception as e:
        return (ip, '', '', '')

def process_cname_record(record: Tuple[str, str]) -> List[Tuple[str, str, str, str, str]]:
    """Обрабатывает одну CNAME запись"""
    hostname, cname_target = record
    results = []
    
    ip_addresses = resolve_cname_to_ip(cname_target)
    
    for ip in ip_addresses:
        ip, cidr, asn, org = get_asn_info_ipwhois(ip)
        results.append((hostname, ip, cidr, asn, org))
    
    return results

def main():
    zone_data = sys.stdin.read()
    cname_records = parse_zone_dump(zone_data)
    
    if not cname_records:
        print("No CNAME records found", file=sys.stderr)
        return
    
    all_results = []
    
    # Обрабатываем последовательно для избежания rate limiting
    for record in cname_records:
        try:
            results = process_cname_record(record)
            all_results.extend(results)
        except Exception as e:
            print(f"Error processing {record}: {e}", file=sys.stderr)
    
    for hostname, ip, cidr, asn, org in all_results:
        if ip:
            print(f"{hostname}\t{ip}\t{cidr}\t{asn}\t{org}")

if __name__ == "__main__":
    main()
