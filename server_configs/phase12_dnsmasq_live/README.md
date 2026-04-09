# Phase 12.1 - Manual dnsmasq live integration snapshot

This folder contains a snapshot of the live server dnsmasq configuration taken after manual live integration testing.

## Purpose
To document the server-side configuration used to enable live DNS filtering in Phase 12.

## Files included
- dnsmasq.conf
- dnsmasq.d/safeconnect_blocklist.conf

## Summary of changes
- Enabled dnsmasq include directory loading with `conf-dir=/etc/dnsmasq.d/,*.conf`
- Deployed generated blocklist into `/etc/dnsmasq.d/safeconnect_blocklist.conf`
- Removed old conflicting test file from `/etc/dnsmasq.d/`
- Configured upstream resolvers explicitly using:
  - `no-resolv`
  - `server=1.1.1.1`
  - `server=8.8.8.8`

## Validation
- `dnsmasq --test` returned syntax OK
- dnsmasq service restarted successfully
- client VM was configured to use SafeConnect-Pi as DNS
- allowed domains resolved normally
- blocked domains returned `0.0.0.0`
