# Security

wg-gateway-link holds the route to every device behind its hub and signs in
to them, so a vulnerability here can matter a lot. Please report one
privately.

## Reporting

Use GitHub's private vulnerability reporting: **Security**, then **Report a
vulnerability**, on this repository. Or email joseph@pulzr.net.

Include what you found, how to reproduce it, and which version or commit.
You will get an answer within a week. Please give us a reasonable time to
fix it before you publish.

## Supported versions

The latest release, and `main`.

## In scope

- Calling any route but `/health` without a valid token for the configured
  issuer and audience.
- Reaching an address outside `GATEWAY_VPN_CIDRS`, the cluster, the pod, or
  one gateway from another through the hub.
- A credential, a device cookie or a session seal key written to a log, an
  audit event, a response, or the browser.
- One technician's device session used by another: a session id that works
  for another gateway or target, or device cookies shared between sessions.
- A login recipe that gets the secret into a path, query, injected header or
  logout request, or makes a request off the device.
- Crashes or unbounded memory from what a device sends.

## Out of scope

- Your decision service's own choices: gateway-link does what a valid token
  asks.
- Rate limiting beyond the built-in per-address limits: put a proxy in front.
- A deploy that exposes the service outside its NetworkPolicy.
