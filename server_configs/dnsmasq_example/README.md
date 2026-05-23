# dnsmasq Example Configuration

This folder contains example `dnsmasq` configuration files for deploying SafeConnect-Pi as a local DNS filtering service.

## Purpose

These files show the type of `dnsmasq` configuration used during the SafeConnect-Pi VM prototype and can be adapted for Raspberry Pi or Linux server deployment.

They are provided as reference examples only. Live deployment paths, upstream DNS resolvers, interface bindings and file permissions may need to be adjusted for the target environment.

## Files included

- `dnsmasq.conf` – example base dnsmasq configuration
- `dnsmasq.d/README` – notes for the dnsmasq include directory

Generated blocklist files are not stored in the repository. They are created by SafeConnect-Pi during configuration apply/update.

## Key configuration points

The example configuration demonstrates:

- use of a dnsmasq include directory
- explicit upstream DNS resolvers
- local DNS forwarding and filtering
- integration with generated SafeConnect-Pi blocklist files

Example include directive:

```text
conf-dir=/etc/dnsmasq.d/,*.conf

Example upstream resolver settings:

no-resolv
server=1.1.1.1
server=8.8.8.8

SafeConnect-Pi generates and deploys files such as:

/etc/dnsmasq.d/safeconnect_blocklist.conf
/etc/dnsmasq.d/safeconnect_safesearch.conf
These files are runtime outputs and are intentionally excluded from the GitHub repository.

Validation

After adapting the configuration, validate dnsmasq before restarting:

sudo dnsmasq --test

Then restart dnsmasq:

sudo systemctl restart dnsmasq

Notes

This configuration is intended as a starting point. Deployment should also consider:

static IP configuration for the SafeConnect-Pi device
router DHCP/DNS settings
IPv6 DNS behaviour
client-side DNS caching
firewall rules preventing DNS bypass