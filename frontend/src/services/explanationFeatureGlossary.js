// Descriptions and normalized units for the public v1.2.0 feature catalog.
// Source: engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/feature_catalog.json
// and engine/app/services/cic_unsw_extractor.py. Historical schemas need their own catalog.
const features = {
  'Flow Duration': ['Elapsed time between the first and last packet of the flow.', 'microsecond'],
  'Total Fwd Packet': ['Number of packets in the forward direction.', 'packet'],
  'Total Bwd packets': ['Number of packets in the reverse direction.', 'packet'],
  'Total Length of Fwd Packet': ['Total transport payload size in the forward direction.', 'byte'],
  'Total Length of Bwd Packet': ['Total transport payload size in the reverse direction.', 'byte'],
  'Flow Bytes/s': ['Total transport payload bytes per second of flow duration.', 'byte_per_second'],
  'Flow Packets/s': ['Packets in both directions per second of flow duration.', 'packet_per_second'],
  'Fwd Packets/s': ['Forward packets per second of flow duration.', 'packet_per_second'],
  'Bwd Packets/s': ['Reverse packets per second of flow duration.', 'packet_per_second'],
  'Down/Up Ratio': ['Integer ratio of reverse to forward packet counts.', 'dimensionless'],
  'Average Packet Size': ['Average transport payload size per packet across both directions.', 'byte'],
  'Fwd Segment Size Avg': ['Mean transport payload size of forward packets.', 'byte'],
  'Bwd Segment Size Avg': ['Mean transport payload size of reverse packets.', 'byte'],
  'Fwd Act Data Pkts': ['Number of forward packets carrying transport payload.', 'packet'],
  'Packet Length Variance': ['Variance of transport payload sizes across both directions.', 'byte_squared'],
  is_single_packet: ['1 when the flow contains exactly one packet, otherwise 0.', 'dimensionless'],
  has_bwd_response: ['1 when at least one reverse packet was observed, otherwise 0.', 'dimensionless'],
  bwd_fwd_pkt_ratio: ['Reverse packet count divided by forward packet count (zero if no forward packets).', 'dimensionless'],
  zero_payload_flow: ['1 when total transport payload size is zero in both directions.', 'dimensionless'],
  is_tcp: ['1 when the IPv4 transport protocol is TCP, otherwise 0.', 'dimensionless'],
  tcp_syn_only: ['1 for an unanswered TCP SYN probe without ACK, RST, FIN or reverse packets.', 'dimensionless'],
  tcp_has_rst: ['1 when a TCP reset flag was observed, otherwise 0.', 'dimensionless'],
  tcp_has_fin: ['1 when a TCP finish flag was observed, otherwise 0.', 'dimensionless'],
  tcp_syn_ack_ratio: ['TCP SYN flag count divided by the ACK flag count (at least 1 in the denominator).', 'dimensionless'],
};

const statistics = { Min: 'Minimum', Max: 'Maximum', Mean: 'Average', Std: 'Standard deviation' };
for (const [suffix, statistic] of Object.entries(statistics)) {
  for (const [prefix, direction] of [['Fwd Packet Length', 'forward'], ['Bwd Packet Length', 'reverse'], ['Packet Length', 'all']]) {
    features[`${prefix} ${suffix}`] = [`${statistic} transport payload size of ${direction} packets.`, 'byte'];
  }
  for (const [prefix, direction] of [['Flow IAT', 'consecutive packets'], ['Fwd IAT', 'consecutive forward packets'], ['Bwd IAT', 'consecutive reverse packets']]) {
    features[`${prefix} ${suffix}`] = [`${statistic} time between ${direction}.`, 'microsecond'];
  }
  for (const kind of ['Active', 'Idle']) {
    features[`${kind} ${suffix}`] = [`${statistic} duration of ${kind.toLowerCase()} periods during the flow.`, 'microsecond'];
  }
}
features['Fwd IAT Total'] = ['Total interarrival time between forward packets.', 'microsecond'];
features['Bwd IAT Total'] = ['Total interarrival time between reverse packets.', 'microsecond'];

export function featureDefinition(identity, name) {
  if (identity?.modelVersion !== 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0'
      || identity?.featureSchemaVersion !== 'witness-scan-no-win-58-v1'
      || !Object.hasOwn(features, name)) return null;
  const [definition, unit] = features[name];
  return { definition, unit };
}
