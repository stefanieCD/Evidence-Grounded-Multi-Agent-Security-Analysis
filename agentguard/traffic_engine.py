"""Bounded, deterministic offline network evidence extraction.

Packet decoders are the unmodified dpkt 1.9.8 package. This adapter validates
container framing, tracks skipped records and projects only allowlisted metadata.
It does not capture traffic, decrypt TLS or reassemble TCP/IP streams.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import socket
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone
from importlib import resources

from ._vendor import dpkt

# Upstream's post-import hook matches only the top-level package name. Calling
# its public module hooks enables the same dispatch tables under our namespace.
dpkt.ip._mod_init()
dpkt.ethernet._mod_init()

MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 50000
MAX_TEXT_ROWS = 5000
MAX_FLOWS = 2000
MAX_LINE_BYTES = 65536
FORMATS = ('auto', 'pcap', 'pcapng', 'zeek_jsonl', 'suricata_eve', 'splunk_stream_jsonl', 'socket_observation')
LIMITS = {'input_bytes': MAX_INPUT_BYTES, 'packets': MAX_PACKETS,
          'text_rows': MAX_TEXT_ROWS, 'flows': MAX_FLOWS, 'line_bytes': MAX_LINE_BYTES}
_META = ('applications', 'dns_names', 'tls_names', 'http_hosts', 'http_methods')


class TrafficError(ValueError):
    """Invalid capture or unsupported input request."""


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=False).encode()).hexdigest()


def _number(value, default=0):
    if value is None or value == '-':
        return default
    if isinstance(value, bool):
        raise ValueError('boolean counter')
    result = float(value)
    if not math.isfinite(result) or result < 0 or result > 2 ** 53:
        raise ValueError('invalid nonnegative counter')
    return result


def _integer(value, default=0):
    result = _number(value, default)
    if int(result) != result:
        raise ValueError('noninteger counter')
    return int(result)


def _time(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        n = float(value)
    elif isinstance(value, str):
        # EVE uses numeric UTC offsets without a colon, e.g. -0400.
        # Python 3.9's ISO parser does not accept that valid sensor format.
        normalized = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', value.replace('Z', '+00:00'))
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            raise ValueError('timestamp timezone missing')
        n = dt.timestamp()
    else:
        raise ValueError('timestamp missing')
    if not math.isfinite(n) or n < 0 or n > 253402300799:
        raise ValueError('invalid timestamp')
    return n


def _iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def _ip(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('invalid IP address')
    return str(ipaddress.ip_address(value))


def _port(value):
    n = _integer(value)
    if n > 65535:
        raise ValueError('invalid port')
    return n


def _hostname(value):
    """Project a hostname, never a URL, authorization value or path."""
    if not isinstance(value, str):
        return ''
    value = value.strip().rstrip('.').lower()
    if not value or len(value) > 253 or any(c in value for c in '/\\@?#\r\n\t '):
        return ''
    if value.startswith('['):
        end = value.find(']')
        if end >= 0:
            value = value[1:end]
    elif value.count(':') == 1 and value.rsplit(':', 1)[-1].isdigit():
        value = value.rsplit(':', 1)[0]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        try:
            value = value.encode('idna').decode('ascii')
        except UnicodeError:
            return ''
        return value if re.fullmatch(r'[a-z0-9_.-]{1,253}', value) else ''


def _label(value, maximum=160):
    return ''.join(c for c in str(value) if c.isprintable())[:maximum]


class _Builder:
    def __init__(self, raw, fmt, filename):
        self.sha = hashlib.sha256(raw).hexdigest()
        self.fmt = fmt
        self.flows = {}
        self.snapshots = {}
        self.packet_segments = defaultdict(list)
        self.timeline = defaultdict(lambda: {'flows': set(), 'packets': 0, 'bytes': 0})
        self.alerts = []
        self.coverage = {'input_records': 0, 'accepted_records': 0, 'skipped_records': 0,
                         'malformed_records': 0, 'duplicate_records': 0, 'truncated': False,
                         'limits': dict(LIMITS), 'issues': [], 'omitted_issue_count': 0,
                         'capture_truncated_records': 0, 'unknown_packet_count_records': 0,
                         'unknown_byte_count_records': 0}
        self.provenance = {'input_sha256': self.sha, 'input_bytes': len(raw),
                           'filename': _label(str(filename).replace('\\', '/').split('/')[-1], 160),
                           'format': fmt, 'parser': 'dpkt' if fmt in ('pcap', 'pcapng') else 'structured_metadata_adapter',
                           'parser_version': '1.9.8' if fmt in ('pcap', 'pcapng') else '1',
                           'source_records_scheme': '1-based packet index' if fmt in ('pcap', 'pcapng') else '1-based physical line index',
                           'byte_semantics': 'captured link-layer bytes' if fmt in ('pcap', 'pcapng') else 'upstream reported connection bytes; no count inferred from metadata rows',
                           'flow_semantics': 'bidirectional five-tuple plus upstream connection identifier; packet captures split after 300 seconds idle',
                           'capabilities': ['ipv4', 'ipv6', 'tcp', 'udp', 'icmp', 'dns_metadata', 'http_method_host', 'tls_clienthello_sni'],
                           'limitations': ['No live capture or active probing', 'No TLS decryption', 'No TCP stream or IP fragment reassembly',
                                           'Packet application metadata requires a complete message in one captured packet',
                                           'Packet counts include retransmissions; flows are observed five-tuple aggregates, not confirmed sessions',
                                           'Structured telemetry is imported, not generated by running its original sensor engine']}
        if fmt == 'splunk_stream_jsonl':
            self.provenance.update(parser='splunk_stream_tcp_adapter',
                capabilities=['ipv4','ipv6','tcp','reported_application'],
                byte_semantics='Splunk Stream TCP bytes_in: client to server; bytes_out: server to client',
                field_reference='https://help.splunk.com/en/splunk-enterprise/collect-stream-data/install-and-configure-splunk-stream/8.0/protocols/simple-transport',
                flow_semantics='Original TCP five tuple and first-packet timestamp; repeated cumulative counters use maxima',
                limitations=['TCP flow metadata imported from the original Stream sensor',
                             'No payload, content, DNS names, HTTP URLs or TLS content extracted',
                             'Sensor event times are preserved; no timestamp alignment or address substitution'])
        if fmt == 'socket_observation':
            self.provenance.update(parser='os_socket_observation_adapter',
                byte_semantics='No packet or byte counters are available from OS socket observations',
                capabilities=['tcp_endpoint_observation','local_process_identity'],
                flow_semantics='Observed established TCP endpoints; observation time is not connection creation time',
                limitations=['No packets, payloads, DNS, HTTP or TLS content captured',
                             'Only sockets visible to the current OS user; short-lived connections between polls can be missed',
                             'Observation timestamps do not prove when a connection was created'])

    def issue(self, code, record=None, malformed=False, truncated=False):
        if len(self.coverage['issues']) < 40:
            self.coverage['issues'].append({'code': code, 'record': record})
        else:
            self.coverage['omitted_issue_count'] += 1
        if malformed:
            self.coverage['malformed_records'] += 1
        if truncated:
            self.coverage['truncated'] = True

    def add(self, row, index, snapshot_id=None):
        base = (row['protocol'],) + tuple(sorted(((row['src_ip'], row['src_port']), (row['dst_ip'], row['dst_port']))))
        if snapshot_id:
            key = base + (snapshot_id,)
        elif self.fmt in ('zeek_jsonl', 'suricata_eve', 'splunk_stream_jsonl'):
            # No sensor connection identity: do not silently combine unrelated
            # cumulative records that happen to reuse a five tuple.
            key = base + ('record:%d' % index,)
        else:
            segments = self.packet_segments[base]
            key = next((k for k in reversed(segments) if self.flows[k]['_start'] - 300 <= row['start'] <= self.flows[k]['_end'] + 300), None)
            if key is None:
                key = base + ('segment:%d' % (len(segments) + 1),)
                if len(self.flows) < MAX_FLOWS:
                    segments.append(key)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= MAX_FLOWS:
                self.coverage['skipped_records'] += 1
                self.issue('flow_limit', index, truncated=True)
                return
            flow = {'id': 'flow-' + _digest([self.sha, key])[:16],
                    **{k: row[k] for k in ('src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol')},
                    '_start': row['start'], '_end': row['end'],
                    'packets': 0, 'bytes': 0, 'packets_to_server': 0, 'packets_to_client': 0,
                    'bytes_to_server': 0, 'bytes_to_client': 0,
                    'source_records': [], 'source_record_count': 0, 'connection_ids': [],
                    'dns_queries': 0, 'dns_responses': 0, 'dns_failures': 0,
                    'tcp_syn_packets': 0, 'tcp_reset_packets': 0,
                    'direction_basis': 'first observed endpoint, not verified client/server',
                    **{k: [] for k in _META}}
            self.flows[key] = flow
            if self.fmt == 'splunk_stream_jsonl':
                flow['direction_basis']='upstream Splunk Stream client/server direction'
        forward = (row['src_ip'], row['src_port']) == (flow['src_ip'], flow['src_port'])
        flow['_start'] = min(flow['_start'], row['start'])
        flow['_end'] = max(flow['_end'], row['end'])
        flow['source_records'].append(index)
        flow['source_record_count'] += 1
        if row.get('local_processes'):
            processes=flow.setdefault('local_processes',[])
            for process in row['local_processes']:
                if process not in processes and len(processes)<16:
                    processes.append(process)
            flow['observation_basis']='OS established socket snapshot; first observed time, not connection birth'
        for name in _META:
            for value in row.get(name, []):
                if value and value not in flow[name]:
                    if len(flow[name]) < 64:
                        flow[name].append(value)
                    else:
                        self.issue('metadata_value_limit', index, truncated=True)
        if snapshot_id and snapshot_id not in flow['connection_ids'] and len(flow['connection_ids']) < 64:
            flow['connection_ids'].append(snapshot_id)
        counters = [row.get('p_forward', 0), row.get('p_reverse', 0), row.get('b_forward', 0), row.get('b_reverse', 0)]
        if not forward:
            counters = [counters[1], counters[0], counters[3], counters[2]]
        if snapshot_id:
            # Flow logs may emit cumulative snapshots. Use per-connection maxima,
            # not sum; application records never count as extra packets.
            prev = self.snapshots.get((key, snapshot_id), [0, 0, 0, 0])
            new = [max(a, b) for a, b in zip(prev, counters)]
            counters = [a - b for a, b in zip(new, prev)]
            self.snapshots[(key, snapshot_id)] = new
        for name, count in zip(('packets_to_server', 'packets_to_client', 'bytes_to_server', 'bytes_to_client'), counters):
            flow[name] += count
        flow['packets'] += counters[0] + counters[1]
        flow['bytes'] += counters[2] + counters[3]
        for name in ('dns_queries', 'dns_responses', 'dns_failures', 'tcp_syn_packets', 'tcp_reset_packets'):
            flow[name] += row.get(name, 0)
        slot = int(row['start'] // 60) * 60
        bucket = self.timeline[slot]
        bucket['flows'].add(flow['id']); bucket['packets'] += counters[0] + counters[1]; bucket['bytes'] += counters[2] + counters[3]
        if row.get('alert'):
            self.alerts.append((flow['id'], index, row['alert']))
        self.coverage['accepted_records'] += 1

    def finish(self):
        flows = list(self.flows.values())
        for f in flows:
            f['start_time'] = _iso(f.pop('_start')); f['end_time'] = _iso(f.pop('_end'))
            for name in _META:
                f[name].sort()
        flows.sort(key=lambda f: (f['start_time'], f['id']))
        indicators = _indicators(flows, self.alerts)
        self.coverage['omitted_indicator_count'] = max(0, len(indicators) - 300)
        if len(indicators) > 300:
            self.issue('indicator_limit', truncated=True)
            indicators = indicators[:300]
        hosts = {f[k] for f in flows for k in ('src_ip', 'dst_ip')}
        protocols = Counter(f['protocol'] for f in flows)
        timeline = [{'timestamp': _iso(t), 'flows': len(v['flows']), 'packets': v['packets'], 'bytes': v['bytes']} for t, v in sorted(self.timeline.items())]
        return {'schema_version': 1, 'flows': flows, 'indicators': indicators,
                'overview': {'flow_count': len(flows), 'packet_count': sum(f['packets'] for f in flows),
                             'byte_count': sum(f['bytes'] for f in flows), 'host_count': len(hosts),
                             'indicator_count': len(indicators), 'protocols': dict(sorted(protocols.items())),
                             'first_time': min((f['start_time'] for f in flows), default=None),
                             'last_time': max((f['end_time'] for f in flows), default=None)},
                'timeline': timeline, 'coverage': self.coverage, 'provenance': self.provenance}


def _pcap_records(raw, builder):
    if len(raw) < 24:
        raise TrafficError('PCAP 文件头不完整')
    header = dpkt.pcap.FileHdr(raw[:24]); magic = header.magic
    cls = dpkt.pcap.MAGIC_TO_PKT_HDR.get(magic)
    if cls is None:
        raise TrafficError('不支持的 PCAP 文件头')
    if magic in (dpkt.pcap.PMUDPCT_MAGIC, dpkt.pcap.PMUDPCT_MAGIC_NANO, dpkt.pcap.PACPDOM_MAGIC):
        header = dpkt.pcap.LEFileHdr(raw[:24])
    if (header.v_major, header.v_minor) != (2, 4):
        raise TrafficError('不支持的 PCAP 版本')
    divisor = 1e9 if magic in (dpkt.pcap.TCPDUMP_MAGIC_NANO, dpkt.pcap.PMUDPCT_MAGIC_NANO) else 1e6
    offset = 24; index = 0
    while offset < len(raw):
        index += 1
        if index > MAX_PACKETS:
            builder.issue('packet_limit', index, truncated=True); break
        builder.coverage['input_records'] += 1
        if len(raw) - offset < cls.__hdr_len__:
            builder.issue('truncated_packet_header', index, malformed=True, truncated=True); builder.coverage['skipped_records'] += 1; break
        ph = cls(raw[offset:offset + cls.__hdr_len__]); offset += cls.__hdr_len__
        if ph.caplen > len(raw) - offset or ph.caplen > ph.len or ph.tv_usec >= divisor:
            builder.issue('invalid_or_truncated_packet_length', index, malformed=True, truncated=True); builder.coverage['skipped_records'] += 1; break
        packet = raw[offset:offset + ph.caplen]; offset += ph.caplen
        if ph.caplen < ph.len:
            builder.coverage['capture_truncated_records'] += 1
            builder.issue('capture_snaplen_truncation', index)
        yield index, ph.tv_sec + ph.tv_usec / divisor, packet, header.linktype


def _pcapng_records(raw, builder):
    offset = 0; endian = None; interfaces = []; index = 0
    while offset < len(raw):
        if len(raw) - offset < 12:
            builder.issue('truncated_pcapng_block_header', index + 1, malformed=True, truncated=True); break
        shb = raw[offset:offset + 4] == b'\x0a\x0d\x0d\x0a'
        if shb:
            bom = raw[offset + 8:offset + 12]
            endian = '<' if bom == b'\x4d\x3c\x2b\x1a' else '>' if bom == b'\x1a\x2b\x3c\x4d' else None
            if endian is None:
                raise TrafficError('PCAPNG 字节序标识无效')
            interfaces = []
        if endian is None:
            raise TrafficError('PCAPNG 缺少节头')
        kind, size = struct.unpack(endian + 'II', raw[offset:offset + 8])
        if size < 12 or size % 4 or size > len(raw) - offset:
            builder.issue('invalid_or_truncated_pcapng_block', index + 1, malformed=True, truncated=True); break
        block = raw[offset:offset + size]; offset += size
        if struct.unpack(endian + 'I', block[-4:])[0] != size:
            builder.issue('pcapng_block_length_mismatch', index + 1, malformed=True, truncated=True); break
        suffix = 'LE' if endian == '<' else ''
        try:
            if shb:
                header = getattr(dpkt.pcapng, 'SectionHeaderBlock' + suffix)(block)
                if header.v_major != 1:
                    raise ValueError('unsupported version')
            elif kind == 1:
                idb = getattr(dpkt.pcapng, 'InterfaceDescriptionBlock' + suffix)(block)
                div, ts_offset = 1e6, 0
                for opt in idb.opts:
                    if opt.code == 9:
                        v = opt.data[0]; exponent = v & 127
                        if exponent > 30:
                            raise ValueError('timestamp resolution bound')
                        div = (2 if v & 128 else 10) ** exponent
                    elif opt.code == 14:
                        ts_offset = struct.unpack(endian + 'q', opt.data)[0]
                interfaces.append((idb.linktype, div, ts_offset))
                if len(interfaces) > 256:
                    builder.issue('pcapng_interface_limit', index, truncated=True); break
            elif kind in (2, 6):
                index += 1
                if index > MAX_PACKETS:
                    builder.issue('packet_limit', index, truncated=True); break
                builder.coverage['input_records'] += 1
                pkt = getattr(dpkt.pcapng, ('EnhancedPacketBlock' if kind == 6 else 'PacketBlock') + suffix)(block)
                if pkt.iface_id >= len(interfaces) or pkt.caplen > pkt.pkt_len or len(pkt.pkt_data) != pkt.caplen:
                    raise ValueError('invalid interface or packet length')
                link, divisor, tsoffset = interfaces[pkt.iface_id]
                if pkt.caplen < pkt.pkt_len:
                    builder.coverage['capture_truncated_records'] += 1; builder.issue('capture_snaplen_truncation', index)
                yield index, tsoffset + ((pkt.ts_high << 32) | pkt.ts_low) / divisor, pkt.pkt_data, link
            elif kind == 3:
                index += 1
                if index > MAX_PACKETS:
                    builder.issue('packet_limit', index, truncated=True); break
                builder.coverage['input_records'] += 1; builder.coverage['skipped_records'] += 1
                builder.issue('simple_packet_block_without_timestamp', index)
        except (ValueError, IndexError, struct.error, dpkt.UnpackError) as exc:
            builder.issue('invalid_pcapng_block', index or None, malformed=True)
            if kind in (2, 6):
                builder.coverage['skipped_records'] += 1
            else:
                # Unknown interface state must not be reused for following blocks.
                builder.coverage['truncated'] = True; break
    if not interfaces:
        raise TrafficError('PCAPNG 缺少有效接口描述')


def _tls_names(payload):
    names = []
    try:
        records, consumed = dpkt.ssl.tls_multi_factory(payload)
        for record in records:
            if record.type != 22:
                continue
            handshake = dpkt.ssl.TLSHandshake(record.data)
            hello = handshake.data
            if handshake.type != 1 or not isinstance(hello, dpkt.ssl.TLSClientHello):
                continue
            for kind, body in getattr(hello, 'extensions', []):
                if kind != 0 or len(body) < 2:
                    continue
                size = struct.unpack('!H', body[:2])[0]
                if size != len(body) - 2:
                    continue
                offset = 2
                while offset + 3 <= len(body):
                    name_type = body[offset]; length = struct.unpack('!H', body[offset + 1:offset + 3])[0]; offset += 3
                    if offset + length > len(body):
                        break
                    if name_type == 0:
                        name = _hostname(body[offset:offset + length].decode('ascii', 'ignore'))
                        if name:
                            names.append(name)
                    offset += length
    except (dpkt.UnpackError, ValueError, IndexError, struct.error, RecursionError):
        pass
    return names


def _packet_row(timestamp, packet, link):
    ts = _time(timestamp)
    if link == 1:
        network = dpkt.ethernet.Ethernet(packet).data
    elif link in (12, 101, 228, 229):
        if not packet:
            raise ValueError('empty IP packet')
        network = dpkt.ip.IP(packet) if packet[0] >> 4 == 4 else dpkt.ip6.IP6(packet) if packet[0] >> 4 == 6 else None
    elif link == 113:
        network = dpkt.sll.SLL(packet).data
    elif link == 276:
        network = dpkt.sll2.SLL2(packet).data
    else:
        return None, 'unsupported_linktype'
    if not isinstance(network, (dpkt.ip.IP, dpkt.ip6.IP6)):
        return None, 'non_ip_packet'
    if isinstance(network, dpkt.ip.IP):
        if network.offset or network.mf:
            return None, 'ip_fragment_without_reassembly'
        src = socket.inet_ntop(socket.AF_INET, network.src); dst = socket.inet_ntop(socket.AF_INET, network.dst)
        proto_num = network.p
    else:
        if 44 in getattr(network, 'extension_hdrs', {}):
            return None, 'ip_fragment_without_reassembly'
        src = socket.inet_ntop(socket.AF_INET6, network.src); dst = socket.inet_ntop(socket.AF_INET6, network.dst)
        proto_num = getattr(network, 'p', network.nxt)
    transport = network.data
    protocol = {6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPV6'}.get(proto_num, 'IP-%d' % proto_num)
    if proto_num in (6, 17) and not isinstance(transport, (dpkt.tcp.TCP, dpkt.udp.UDP)):
        raise ValueError('transport header incomplete')
    row = {'src_ip': src, 'dst_ip': dst, 'src_port': getattr(transport, 'sport', 0), 'dst_port': getattr(transport, 'dport', 0),
           'protocol': protocol, 'start': ts, 'end': ts, 'p_forward': 1, 'b_forward': len(packet), **{k: [] for k in _META}}
    if isinstance(transport, dpkt.tcp.TCP):
        row['tcp_syn_packets'] = int(bool(transport.flags & dpkt.tcp.TH_SYN) and not bool(transport.flags & dpkt.tcp.TH_ACK))
        row['tcp_reset_packets'] = int(bool(transport.flags & dpkt.tcp.TH_RST))
    payload = getattr(transport, 'data', b'')
    if not isinstance(payload, bytes):
        return row, None
    if isinstance(transport, (dpkt.tcp.TCP, dpkt.udp.UDP)) and 53 in (transport.sport, transport.dport):
        data = payload
        if isinstance(transport, dpkt.tcp.TCP):
            if len(data) < 2 or struct.unpack('!H', data[:2])[0] != len(data) - 2:
                return row, 'dns_message_not_complete_in_packet'
            data = data[2:]
        try:
            dns = dpkt.dns.DNS(data)
            row['applications'].append('DNS')
            row['dns_names'] = [_hostname(q.name) for q in dns.qd if _hostname(q.name)]
            row['dns_queries'] = int(dns.qr == 0); row['dns_responses'] = int(dns.qr == 1)
            row['dns_failures'] = int(dns.qr == 1 and dns.rcode != 0)
        except (dpkt.UnpackError, ValueError, IndexError):
            if data:
                return row, 'dns_message_not_complete_in_packet'
    if isinstance(transport, dpkt.tcp.TCP) and payload:
        # Parse headers only. A request body, URL/query, Cookie, Authorization and
        # response payload are never copied into analysis/model evidence.
        head = payload.split(b'\r\n\r\n', 1)[0]
        if len(head) <= 16384 and b'\r\n\r\n' in payload and re.match(br'^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) ', head):
            lines = head.split(b'\r\n'); method = lines[0].split(b' ', 1)[0].decode('ascii')
            row['applications'].append('HTTP'); row['http_methods'].append(method)
            for line in lines[1:]:
                if line.lower().startswith(b'host:'):
                    host = _hostname(line[5:].decode('ascii', 'ignore').strip())
                    if host:
                        row['http_hosts'].append(host)
        if payload[:1] == b'\x16':
            names = _tls_names(payload)
            if names:
                row['applications'].append('TLS'); row['tls_names'] = names
    return row, None


def _structured_row(obj, fmt):
    if not isinstance(obj, dict):
        raise ValueError('row must be object')
    row = {k: [] for k in _META}; snapshot = None
    if fmt == 'socket_observation':
        required={'kind','observation_id','observed_at','src_ip','src_port','dst_ip','dst_port','protocol','local_processes'}
        if set(obj)!=required or obj['kind']!='socket_observation' or obj['protocol']!='TCP':
            raise ValueError('invalid socket observation')
        if not isinstance(obj['observation_id'],str) or not re.fullmatch('[a-f0-9]{64}',obj['observation_id']):
            raise ValueError('invalid socket identity')
        row.update(src_ip=_ip(obj['src_ip']),dst_ip=_ip(obj['dst_ip']),src_port=_port(obj['src_port']),dst_port=_port(obj['dst_port']),
                   protocol='TCP',start=_time(obj['observed_at']),end=_time(obj['observed_at']),packets_known=False,bytes_known=False)
        processes=obj['local_processes']
        if not isinstance(processes,list) or not 1<=len(processes)<=16:
            raise ValueError('invalid process evidence')
        row['local_processes']=[]
        for p in processes:
            if not isinstance(p,dict) or set(p)!={'pid','name','fd'} or type(p['pid']) is not int or p['pid']<=0:
                raise ValueError('invalid process identity')
            row['local_processes'].append({'pid':p['pid'],'name':_label(p['name'],80),'fd':_label(p['fd'],20)})
        snapshot='socket:'+obj['observation_id']
    elif fmt == 'splunk_stream_jsonl':
        # Explicit TCP adapter: application names (HTTP/SSL) never infer transport.
        if not all(k in obj for k in ('timestamp','endtime','src_ip','dest_ip','src_port','dest_port')):
            return None, None
        if str(obj.get('transport',obj.get('protocol','tcp'))).lower() not in ('tcp','6'):
            raise ValueError('Stream adapter requires TCP')
        if any(obj[k] in (None,'-','') for k in ('src_port','dest_port')):
            raise ValueError('Stream TCP port missing')
        row.update(src_ip=_ip(obj['src_ip']),dst_ip=_ip(obj['dest_ip']),
                   src_port=_port(obj['src_port']),dst_port=_port(obj['dest_port']),protocol='TCP',
                   start=_time(obj['timestamp']),end=_time(obj['endtime']),
                   p_forward=_integer(obj.get('packets_in')),p_reverse=_integer(obj.get('packets_out')),
                   b_forward=_integer(obj.get('bytes_in')),b_reverse=_integer(obj.get('bytes_out')),
                   packets_known=all(obj.get(k) not in (None,'-') for k in ('packets_in','packets_out')),
                   bytes_known=all(obj.get(k) not in (None,'-') for k in ('bytes_in','bytes_out')))
        snapshot='stream:'+_digest([row[k] for k in ('protocol','src_ip','src_port','dst_ip','dst_port','start')])
        app=obj.get('app')
        if isinstance(app,str) and re.fullmatch('[A-Za-z0-9_-]{1,24}',app):row['applications'].append(app.upper())
    elif fmt == 'zeek_jsonl':
        if not all(k in obj for k in ('id.orig_h', 'id.resp_h', 'ts')):
            return None, None
        row.update(src_ip=_ip(obj['id.orig_h']), dst_ip=_ip(obj['id.resp_h']), src_port=_port(obj.get('id.orig_p')), dst_port=_port(obj.get('id.resp_p')))
        row['start'] = _time(obj['ts']); row['end'] = row['start'] + _number(obj.get('duration'))
        proto = str(obj.get('proto', 'tcp' if any(k in obj for k in ('method', 'server_name')) else 'udp' if 'query' in obj else 'unknown')).upper()
        row['protocol'] = proto if re.fullmatch('[A-Z0-9_-]{1,16}', proto) else 'UNKNOWN'
        uid = obj.get('uid')
        snapshot = 'zeek:' + _label(uid, 100) if isinstance(uid, str) and uid else None
        conn = any(k in obj for k in ('orig_pkts', 'resp_pkts', 'orig_bytes', 'resp_bytes', 'conn_state'))
        if conn:
            row.update(p_forward=_integer(obj.get('orig_pkts')), p_reverse=_integer(obj.get('resp_pkts')),
                       b_forward=_integer(obj.get('orig_ip_bytes', obj.get('orig_bytes'))), b_reverse=_integer(obj.get('resp_ip_bytes', obj.get('resp_bytes'))))
        row['packets_known'] = 'orig_pkts' in obj or 'resp_pkts' in obj
        row['bytes_known'] = any(k in obj for k in ('orig_ip_bytes', 'orig_bytes', 'resp_ip_bytes', 'resp_bytes'))
        service = obj.get('service')
        if isinstance(service, str) and re.fullmatch('[A-Za-z0-9_, -]{1,64}', service):
            row['applications'].extend(x.strip().upper() for x in service.split(',') if x.strip())
        if 'query' in obj:
            row['applications'].append('DNS'); row['dns_names'] = [_hostname(obj['query'])]
            row['dns_queries'] = 1
            response = obj.get('rcode') not in (None, '-') or obj.get('rcode_name') not in (None, '-')
            row['dns_responses'] = int(response)
            row['dns_failures'] = int(response and (obj.get('rcode') not in (None, '-', 0) or obj.get('rcode_name') not in (None, '-', 'NOERROR')))
        if 'host' in obj or 'method' in obj:
            row['applications'].append('HTTP'); row['http_hosts'] = [_hostname(obj.get('host'))]
            if obj.get('method') in ('GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE'):
                row['http_methods'] = [obj['method']]
        if 'server_name' in obj:
            row['applications'].append('TLS'); row['tls_names'] = [_hostname(obj['server_name'])]
    else:
        kind = obj.get('event_type')
        if kind not in ('flow', 'dns', 'http', 'tls', 'alert'):
            return None, None
        row.update(src_ip=_ip(obj.get('src_ip')), dst_ip=_ip(obj.get('dest_ip')), src_port=_port(obj.get('src_port')), dst_port=_port(obj.get('dest_port')))
        ts = _time(obj.get('timestamp')); row['start'] = row['end'] = ts
        protocol = str(obj.get('proto', 'UNKNOWN')).upper()
        row['protocol'] = protocol if re.fullmatch('[A-Z0-9_-]{1,16}', protocol) else 'UNKNOWN'
        fid = obj.get('flow_id')
        snapshot = 'eve:' + _label(fid, 100) if isinstance(fid, (str, int)) and not isinstance(fid, bool) else None
        row['packets_known'] = row['bytes_known'] = False
        data = obj.get(kind, {})
        if not isinstance(data, dict):
            raise ValueError('event details must be object')
        if kind == 'flow':
            row['start'] = _time(data.get('start', ts)); row['end'] = _time(data.get('end', ts))
            row.update(p_forward=_integer(data.get('pkts_toserver')), p_reverse=_integer(data.get('pkts_toclient')),
                       b_forward=_integer(data.get('bytes_toserver')), b_reverse=_integer(data.get('bytes_toclient')))
            row['packets_known'] = any(k in data for k in ('pkts_toserver', 'pkts_toclient'))
            row['bytes_known'] = any(k in data for k in ('bytes_toserver', 'bytes_toclient'))
        elif kind == 'dns':
            row['applications'].append('DNS'); row['dns_names'] = [_hostname(data.get('rrname'))]
            for item in data.get('queries', []) if isinstance(data.get('queries'), list) else []:
                if isinstance(item, dict):
                    row['dns_names'].append(_hostname(item.get('rrname')))
            response = data.get('type') == 'answer' or 'rcode' in data
            row['dns_queries'] = int(not response); row['dns_responses'] = int(response)
            row['dns_failures'] = int(response and data.get('rcode') not in (None, 0, 'NOERROR'))
        elif kind == 'http':
            row['applications'].append('HTTP'); row['http_hosts'] = [_hostname(data.get('hostname'))]
            if data.get('http_method') in ('GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE'):
                row['http_methods'] = [data['http_method']]
        elif kind == 'tls':
            row['applications'].append('TLS'); row['tls_names'] = [_hostname(data.get('sni'))]
        elif kind == 'alert':
            row['alert'] = {'signature_id': _integer(data.get('signature_id')), 'signature': _label(data.get('signature', '外部检测告警')),
                            'category': _label(data.get('category', '')), 'sensor_severity': _integer(data.get('severity'))}
        app = obj.get('app_proto')
        if isinstance(app, str) and re.fullmatch('[A-Za-z0-9_-]{1,24}', app):
            row['applications'].append(app.upper())
    if row['end'] < row['start']:
        raise ValueError('end before start')
    _iso(row['end'])
    return row, snapshot


def _indicators(flows, alerts):
    result = []
    def add(kind, title, summary, selected, facts, threshold, severity='medium'):
        ids = sorted({f['id'] if isinstance(f, dict) else f for f in selected})
        payload = {'kind': kind, 'severity': severity, 'title': title, 'summary': summary,
                   'flow_ids': ids, 'evidence_ids': ids, 'facts': facts, 'threshold': threshold,
                   'assessment': 'candidate'}
        payload['id'] = 'indicator-' + _digest(payload)[:16]; result.append(payload)
    # Only original direction groups with multiple distinct five tuples in a
    # minute; candidates can equally be authorized monitoring/scanners.
    port_groups = defaultdict(list); host_groups = defaultdict(list); dns_groups = defaultdict(list)
    for f in flows:
        minute = int(_time(f['start_time']) // 60)
        if f['protocol'] in ('TCP', 'UDP'):
            port_groups[(f['src_ip'], f['dst_ip'], minute)].append(f)
            host_groups[(f['src_ip'], f['dst_port'], minute)].append(f)
        if f['dns_responses']:
            dns_groups[f['src_ip']].append(f)
        if f['bytes_to_server'] >= 100 * 1024 * 1024:
            add('high_volume', '较大单向传输待核验', '观测到较大的单向传输；备份、更新等正常业务也可能产生，需结合资产和进程日志。', [f],
                {'bytes_to_server': f['bytes_to_server'], 'src_ip': f['src_ip'], 'dst_ip': f['dst_ip']}, {'bytes_to_server_gte': 100 * 1024 * 1024})
    for (src, dst, minute), group in sorted(port_groups.items()):
        ports = sorted({f['dst_port'] for f in group})
        if len(ports) >= 20:
            add('port_fanout', '多端口连接待核验', '同一来源在一分钟内涉及较多目标端口；这是扫描候选，不能单独认定攻击。', group,
                {'src_ip': src, 'dst_ip': dst, 'distinct_ports': len(ports), 'ports': ports, 'window_start': _iso(minute * 60)}, {'distinct_ports_gte': 20, 'window_seconds': 60})
    for (src, port, minute), group in sorted(host_groups.items()):
        hosts = sorted({f['dst_ip'] for f in group})
        if len(hosts) >= 20:
            add('host_fanout', '多目标连接待核验', '同一来源短时访问多个目标的相同端口；需核验是否为授权发现或管理任务。', group,
                {'src_ip': src, 'dst_port': port, 'distinct_hosts': len(hosts), 'window_start': _iso(minute * 60)}, {'distinct_hosts_gte': 20, 'window_seconds': 60})
    for src, group in sorted(dns_groups.items()):
        responses = sum(f['dns_responses'] for f in group); failures = sum(f['dns_failures'] for f in group)
        if failures >= 10 and failures / responses >= .8:
            add('dns_failure_ratio', 'DNS 失败比例偏高', '所选输入中 DNS 失败比例偏高；可能与配置、拼写、连通性或可疑域名有关，需补证。', group,
                {'src_ip': src, 'responses': responses, 'failures': failures, 'failure_ratio': round(failures / responses, 4)}, {'failures_gte': 10, 'ratio_gte': .8})
    for flow_id, index, alert in alerts:
        add('external_alert', '传感器告警待复核', '保留导入传感器的规则命中，未视为本系统已确认入侵。', [flow_id],
            {'source_record': index, **alert}, {'source': 'imported_suricata_alert'}, 'high' if alert['sensor_severity'] == 1 else 'medium')
    return sorted(result, key=lambda x: x['id'])


def analyze(raw: bytes, format: str = 'auto', filename: str = 'traffic') -> dict:
    """Analyze an immutable input; all IDs/content reproducible from these bytes."""
    if not isinstance(raw, bytes) or not raw:
        raise TrafficError('请输入非空流量文件')
    if len(raw) > MAX_INPUT_BYTES:
        raise TrafficError('流量文件不能超过 8 MiB')
    if format not in FORMATS:
        raise TrafficError('不支持的流量格式')
    if format == 'auto':
        if raw[:4] == b'\x0a\x0d\x0d\x0a':
            format = 'pcapng'
        elif len(raw) >= 4 and struct.unpack('>I', raw[:4])[0] in dpkt.pcap.MAGIC_TO_PKT_HDR:
            format = 'pcap'
        else:
            first = next((line for line in raw.splitlines() if line.strip() and not line.startswith(b'#')), b'')
            try:
                obj = json.loads(first)
                format = ('socket_observation' if isinstance(obj,dict) and obj.get('kind')=='socket_observation'
                          else 'suricata_eve' if isinstance(obj,dict) and 'event_type' in obj
                          else 'splunk_stream_jsonl' if isinstance(obj,dict) and all(k in obj for k in ('timestamp','endtime','src_ip','dest_ip','packets_in','packets_out')) else 'zeek_jsonl')
            except (ValueError, UnicodeError, RecursionError):
                raise TrafficError('无法识别格式；支持 PCAP、PCAPNG 和 JSONL 网络日志')
    builder = _Builder(raw, format, filename)
    if format in ('pcap', 'pcapng'):
        source = _pcap_records(raw, builder) if format == 'pcap' else _pcapng_records(raw, builder)
        for index, timestamp, packet, link in source:
            try:
                row, issue = _packet_row(timestamp, packet, link)
                if issue:
                    builder.issue(issue, index)
                if row is None:
                    builder.coverage['skipped_records'] += 1
                else:
                    builder.add(row, index)
            except (ValueError, OverflowError, OSError, IndexError, struct.error, dpkt.UnpackError, RecursionError):
                builder.issue('invalid_packet_or_timestamp', index, malformed=True)
                builder.coverage['skipped_records'] += 1
    else:
        seen = set()
        for index, line in enumerate(raw.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith(b'#'):
                continue
            if builder.coverage['input_records'] >= MAX_TEXT_ROWS:
                builder.issue('text_row_limit', index, truncated=True); break
            builder.coverage['input_records'] += 1
            if len(line) > MAX_LINE_BYTES:
                builder.issue('text_line_limit', index, malformed=True); builder.coverage['skipped_records'] += 1; continue
            try:
                obj = json.loads(line, parse_constant=lambda x: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
                digest = _digest(obj)
                if digest in seen:
                    builder.coverage['duplicate_records'] += 1; builder.coverage['skipped_records'] += 1; continue
                seen.add(digest)
                row, snapshot = _structured_row(obj, format)
                if row is None:
                    builder.coverage['skipped_records'] += 1; builder.issue('unsupported_telemetry_record', index); continue
                if not row.get('packets_known'):
                    builder.coverage['unknown_packet_count_records'] += 1
                if not row.get('bytes_known'):
                    builder.coverage['unknown_byte_count_records'] += 1
                builder.add(row, index, snapshot)
            except (ValueError, TypeError, KeyError, OverflowError, UnicodeError, RecursionError):
                builder.issue('invalid_json_or_telemetry_fields', index, malformed=True); builder.coverage['skipped_records'] += 1
    return builder.finish()


PUBLIC_MANIFEST_SHA256 = '095f2399f723a0d5102cc0ed2be023f7ab54fb7a09a6fd4479d1549ae822b7d5'


def _public_manifest():
    root = resources.files('agentguard').joinpath('public_traffic')
    raw = root.joinpath('manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != PUBLIC_MANIFEST_SHA256:
        raise TrafficError('公开流量清单摘要不一致')
    manifest = json.loads(raw)
    if hashlib.sha256(root.joinpath('LICENSE').read_bytes()).hexdigest() != manifest['license_sha256']:
        raise TrafficError('公开流量许可材料摘要不一致')
    return root, manifest


def sample_catalog():
    _, manifest = _public_manifest()
    return {'samples': manifest['samples'], 'manifest_sha256': PUBLIC_MANIFEST_SHA256}


def load_sample(identifier):
    root, manifest = _public_manifest()
    metadata = next((row for row in manifest['samples'] if row['id'] == identifier), None)
    if metadata is None:
        raise TrafficError('公开流量样本不存在')
    raw = root.joinpath(metadata['path']).read_bytes()
    if len(raw) != metadata['input_bytes'] or hashlib.sha256(raw).hexdigest() != metadata['sha256']:
        raise TrafficError('公开流量原始文件摘要不一致')
    return {'metadata': metadata, 'raw': raw}
