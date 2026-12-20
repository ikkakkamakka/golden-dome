#!/bin/sh
# Golden Dome: dashboard (Wazuh indexer) retention. New indexes are stored with best_compression; after 7 days an index is
# merged down to one segment (smaller, faster), after 180 days it is deleted. The inventory ('states') indexes are left alone.
# Undo: curl -XDELETE .../_plugins/_ism/policies/gd-retention and .../_template/gd-compress
set -e
C="--cert /etc/wazuh-indexer/certs/admin.pem --key /etc/wazuh-indexer/certs/admin-key.pem --cacert /etc/wazuh-indexer/certs/root-ca.pem"
U=https://127.0.0.1:9200
P='"wazuh-alerts-4.x-*","wazuh-archives-4.x-*","wazuh-monitoring-*","wazuh-statistics-*"'
curl -sf $C -XPUT "$U/_template/gd-compress" -H 'Content-Type: application/json' \
  -d "{\"index_patterns\":[$P],\"order\":5,\"settings\":{\"index.codec\":\"best_compression\"}}"; echo
curl -s $C -XPUT "$U/_plugins/_ism/policies/gd-retention" -H 'Content-Type: application/json' -d "{\"policy\":{
  \"description\":\"Golden Dome: merge after 7 days, delete after 180\",\"default_state\":\"hot\",\"states\":[
   {\"name\":\"hot\",\"actions\":[],\"transitions\":[{\"state_name\":\"warm\",\"conditions\":{\"min_index_age\":\"7d\"}}]},
   {\"name\":\"warm\",\"actions\":[{\"force_merge\":{\"max_num_segments\":1}}],\"transitions\":[{\"state_name\":\"delete\",\"conditions\":{\"min_index_age\":\"180d\"}}]},
   {\"name\":\"delete\",\"actions\":[{\"delete\":{}}],\"transitions\":[]}],
  \"ism_template\":[{\"index_patterns\":[$P],\"priority\":100}]}}"; echo
curl -s $C -XPOST "$U/_plugins/_ism/add/wazuh-alerts-4.x-*,wazuh-monitoring-*,wazuh-statistics-*" -H 'Content-Type: application/json' -d '{"policy_id":"gd-retention"}'; echo
