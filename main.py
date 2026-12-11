#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import time
import sys
import socket
import random
from scapy.all import (
    IP, IPv6, ICMP, TCP, UDP, Raw,
    sr1, conf
)
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet6 import (
    ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6DestUnreach
)
from scapy.as_resolvers import AS_resolver_cymru
from scapy.layers.inet6 import AS_resolver6

conf.verb = 0


def resolve_as(ip):
    try:
        if ':' in ip:
            resolver = AS_resolver6()
        else:
            resolver = AS_resolver_cymru()
        result = resolver.resolve(ip)
        if result and result[0][1]:
            return result[0][1].replace('AS', '')
        return "?"
    except Exception:
        return "?"


def _extract_src_ip(reply, is_ipv6):
    if is_ipv6 and reply.haslayer(IPv6):
        return reply[IPv6].src
    if not is_ipv6 and reply.haslayer(IP):
        return reply[IP].src
    return "*"


def _is_destination_reached(reply, proto, is_ipv6):
    if reply is None:
        return False

    if proto == 'icmp':
        if not is_ipv6:
            return reply.haslayer(ICMP) and reply[ICMP].type == 0
        else:
            return reply.haslayer(ICMPv6EchoReply)

    if proto == 'tcp':
        if reply.haslayer(TCP):
            flags = reply[TCP].flags
            if flags & 0x04 or (flags & 0x12) == 0x12:
                return True
        return False

    if proto == 'udp':
        if reply.haslayer(UDP) and not reply.haslayer(ICMP):
            return True

        if not is_ipv6 and reply.haslayer(ICMP):
            icmp = reply[ICMP]
            if icmp.type == 3 and icmp.code == 3:
                return True

        if is_ipv6:
            if reply.haslayer(ICMPv6DestUnreach):
                return True
        return False

    return False


def traceroute(target, proto='icmp', port=80, timeout=2, max_hops=30, verbose=False):
    is_ipv6 = ':' in target
    ip_layer = IPv6(dst=target) if is_ipv6 else IP(dst=target)
    src_port = random.randint(20000, 60000)

    print(f"traceroute to {target} ({proto.upper()}), {max_hops} hops max, {timeout}s timeout")
    if verbose:
        print(f"{'NUM':<4} {'IP':<23} [AS]       TIME,ms")
    else:
        print(f"{'NUM':<4} {'IP':<23} TIME,ms")

    for ttl in range(1, max_hops + 1):
        if is_ipv6:
            ip_layer.hlim = ttl
        else:
            ip_layer.ttl = ttl

        if proto == 'icmp':
            if is_ipv6:
                pkt = ip_layer / ICMPv6EchoRequest()
            else:
                pkt = ip_layer / ICMP()
        elif proto == 'tcp':
            pkt = ip_layer / TCP(sport=src_port, dport=port, flags='S')
        elif proto == 'udp':
            pkt = ip_layer / UDP(sport=src_port, dport=port) / \
                  DNS(rd=1, qd=DNSQR(qname="example.com", qtype="A"))
        else:
            raise ValueError(f"Неподдерживаемый протокол: {proto}")

        start_time = time.time()
        reply = sr1(pkt, timeout=timeout, verbose=0)
        elapsed_ms = (time.time() - start_time) * 1000

        if reply is None:
            ip_str = "*"
            as_str = "?"
        else:
            ip_str = _extract_src_ip(reply, is_ipv6)
            as_str = resolve_as(ip_str) if (verbose and ip_str != "*") else "?"

        if verbose:
            print(f"{ttl:<4} {ip_str:<23} [{as_str:<6}] {elapsed_ms:.2f}")
        else:
            print(f"{ttl:<4} {ip_str:<23} {elapsed_ms:.2f}")

        if _is_destination_reached(reply, proto, is_ipv6):
            break


def main():
    parser = argparse.ArgumentParser(
        description='Traceroute с поддержкой ICMP, TCP, UDP, IPv4 и IPv6',
        usage='%(prog)s [OPTIONS] IP_ADDRESS {tcp|udp|icmp}'
    )
    parser.add_argument('target', help='IP-адрес назначения (IPv4 или IPv6)')
    parser.add_argument('proto', choices=['tcp', 'udp', 'icmp'], help='Протокол')
    parser.add_argument('-t', '--timeout', type=float, default=2.0,
                        help='Таймаут ожидания ответа в секундах (по умолчанию 2)')
    parser.add_argument('-p', '--port', type=int, default=80,
                        help='Порт для TCP/UDP (по умолчанию 80)')
    parser.add_argument('-n', '--max-hops', type=int, default=30,
                        help='Максимальное количество запросов (TTL) (по умолчанию 30)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Выводить номер автономной системы (AS)')

    args = parser.parse_args()

    try:
        family = socket.AF_INET6 if ':' in args.target else socket.AF_INET
        socket.inet_pton(family, args.target)
    except socket.error:
        print(f"Ошибка: '{args.target}' не является корректным IP-адресом",
              file=sys.stderr)
        sys.exit(1)

    traceroute(
        target=args.target,
        proto=args.proto,
        port=args.port,
        timeout=args.timeout,
        max_hops=args.max_hops,
        verbose=args.verbose,
    )


if __name__ == '__main__':
    main()