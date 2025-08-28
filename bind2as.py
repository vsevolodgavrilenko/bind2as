#!/usr/bin/env python3
import sys
import re
import socket
import ipaddress
import requests
import concurrent.futures
from typing import List, Tuple, Dict, Set

def parse_zone_dump(zone_data: str) -> List[Tuple[str, str]]:
    """
    Парсит дамп зоны BIND и извлекает CNAME записи
    """
    cname_records = []
    lines = zone_data.split('\n')
    
    for line in lines:
        line = line.strip()
        if not line or line.startswith(';') or line.startswith('$'):
            continue
            
        # Разбиваем строку на части
        parts = re.split(r'\s+', line)
        if len(parts) < 5:
            continue
            
        # Проверяем, является ли запись CNAME
        if parts[3] == 'IN' and parts[4] == 'CNAME':
            hostname = parts[0].rstrip('.')
            cname_target = parts[5].rstrip('.')
            cname_records.append((hostname, cname_target))
    
    return cname_records

def resolve_cname_to_ip(cname_target: str) -> List[str]:
    """
    Резолвит CNAME в IP адреса
    """
    try:
        # Получаем все IP адреса для хоста
        ip_addresses = []
        addr_info = socket.getaddrinfo(cname_target, 0, socket.AF_INET)
        for info in addr_info:
            ip = info[4][0]
            if ip not in ip_addresses:
                ip_addresses.append(ip)
        return ip_addresses
    except (socket.gaierror, socket.herror, OSError):
        return []

def get_asn_info(ip: str) -> Tuple[str, str, str, str]:
    """
    Получает информацию об ASN для IP адреса через whois.cymru.com API
    """
    try:
        # Формируем обратный IP для whois запроса
        reverse_ip = '.'.join(reversed(ip.split('.')))
        
        # Запрос к whois.cymru.com
        url = f"https://whois.cymru.com/cgi-bin/whois.cgi?text=begin%0A{reverse_ip}%0Aend"
        response = requests.get(url, timeout=10)
        
        if response.status_code == 200:
            lines = response.text.strip().split('\n')
            if len(lines) > 1:
                # Парсим ответ whois
                parts = lines[1].split('|')
                if len(parts) >= 5:
                    asn = parts[0].strip()
                    cidr = parts[2].strip()
                    country = parts[3].strip()
                    org = parts[4].strip()
                    
                    # Форматируем ASN
                    if asn and not asn.startswith('AS'):
                        asn = f"AS{asn}"
                    
                    return (ip, cidr, asn, org)
        
        return (ip, '', '', '')
        
    except (requests.RequestException, ValueError):
        return (ip, '', '', '')

def process_cname_record(record: Tuple[str, str]) -> List[Tuple[str, str, str, str, str]]:
    """
    Обрабатывает одну CNAME запись
    """
    hostname, cname_target = record
    results = []
    
    # Резолвим CNAME в IP
    ip_addresses = resolve_cname_to_ip(cname_target)
    
    # Для каждого IP получаем информацию об ASN
    for ip in ip_addresses:
        ip, cidr, asn, org = get_asn_info(ip)
        results.append((hostname, ip, cidr, asn, org))
    
    return results

def main():
    # Читаем входные данные из stdin
    zone_data = sys.stdin.read()
    
    # Парсим CNAME записи
    cname_records = parse_zone_dump(zone_data)
    
    if not cname_records:
        print("No CNAME records found in zone dump", file=sys.stderr)
        return
    
    print(f"Found {len(cname_records)} CNAME records to process", file=sys.stderr)
    
    # Обрабатываем записи параллельно для ускорения
    all_results = []
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        future_to_record = {
            executor.submit(process_cname_record, record): record 
            for record in cname_records
        }
        
        for future in concurrent.futures.as_completed(future_to_record):
            try:
                results = future.result()
                all_results.extend(results)
            except Exception as e:
                record = future_to_record[future]
                print(f"Error processing {record}: {e}", file=sys.stderr)
    
    # Выводим результаты
    for hostname, ip, cidr, asn, org in all_results:
        if ip:  # Только если удалось резолвить IP
            print(f"{hostname}\t{ip}\t{cidr}\t{asn}\t{org}")

if __name__ == "__main__":
    main()
