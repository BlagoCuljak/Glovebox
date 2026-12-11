storage "raft" {
  path    = "/openbao/file"
  node_id = "bao1"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true   # reachable only on the internal "backend" network
}
api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"
ui           = false
