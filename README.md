# microkosmos-proxy-engine

An HTTP/1.1 forward-proxy engine. It parses and bounds proxy requests (`CONNECT` tunnels and absolute-form forward requests), and delegates every decision to injected seams: policy, name resolution, address screening, audit, credentials and upstream hops. The engine holds no configuration of its own, reads no files or environment, and performs no cryptography.

## Roadmap

- Now: forward proxy, with optional chaining through upstream proxies.
- Later: reverse-proxy mode behind the same seams.

## Consumers

- Maknae
- Microkosmos

## License

Apache-2.0. See [LICENSE](LICENSE).
