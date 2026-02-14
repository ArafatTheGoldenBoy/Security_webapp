# Hybrid PQC TLS (TLS-First) Guide

This application now supports a TLS-first post-quantum enforcement mode through the `PqcTls` settings in `appsettings.json`.

The app does not directly negotiate hybrid PQC groups itself. Instead, it expects an edge/load balancer/reverse proxy to terminate TLS and send the negotiated group in a trusted header.

## 1. Why this approach

- PQC rollout is currently strongest at the TLS edge.
- TLS termination stacks can adopt hybrid key exchange faster than application runtimes.
- The app enforces policy based on edge-provided negotiation metadata.

## 2. App settings

Configured in `src/SecurityWebapp/appsettings.json`:

```json
"PqcTls": {
  "EnforceHybridOnForwardedRequests": false,
  "RequireForwardedProtoHttps": true,
  "AllowBypassInDevelopment": true,
  "NegotiatedGroupHeader": "X-Tls-Kem",
  "AllowedHybridGroups": [
    "X25519MLKEM768",
    "X25519Kyber768Draft00"
  ]
}
```

Behavior:

- If `EnforceHybridOnForwardedRequests` is `true`, requests must include the configured header with an allowed hybrid group.
- If header is missing/invalid, request is blocked.
- `X-Forwarded-Proto` must be `https` when `RequireForwardedProtoHttps` is enabled.

## 3. Production rollout sequence

1. Enable hybrid PQC TLS on your edge platform.
2. Configure edge to forward:
   - `X-Forwarded-Proto: https`
   - `X-Tls-Kem: <negotiated_group>`
3. Keep app setting `EnforceHybridOnForwardedRequests=false` during validation.
4. Validate headers in logs and live requests.
5. Flip `EnforceHybridOnForwardedRequests=true`.

## 4. Reverse proxy header forwarding example

Your proxy must inject a trusted value for the negotiated group. Use your platform's TLS metadata variable if available, otherwise a policy-constant value matching your configured hybrid group.

Example NGINX pattern:

```nginx
location / {
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Tls-Kem X25519MLKEM768;
    proxy_pass http://securitywebapp_upstream;
}
```

## 5. Verification checklist

- `PqcTls:EnforceHybridOnForwardedRequests=true` in production.
- `X-Tls-Kem` header appears and matches one of `AllowedHybridGroups`.
- Requests without valid `X-Tls-Kem` are rejected.
- HSTS and secure cookies remain enabled.

## 6. Crypto-agility tie-in

This repo now supports JWT key agility via `Jwt:KeyRing`, `Jwt:ActiveKeyId`, and `Jwt:AcceptedAlgorithms`. That allows key rotation while TLS posture evolves independently.
