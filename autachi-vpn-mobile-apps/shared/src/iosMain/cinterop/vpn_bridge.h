// App-process bridge into libautachi_vpn_mobile (see autachi-vpn-mobile/src/ios_bridge.rs).
// The PacketTunnelProvider extension runs the tunnel via the UniFFI Swift
// bindings; these functions exist so the KMP `shared` module can show the node
// identity and DNS entries and manage joined networks while the tunnel is
// stopped.  The symbols are provided by the iOS app target, which links
// AutachiVpnMobile.
//
// Every non-NULL string returned below is heap-allocated and must be freed
// with vpn_bridge_free_string after it has been copied.
#ifndef VPN_BRIDGE_H
#define VPN_BRIDGE_H

// The node's z32 EndpointID, or NULL when the identity cannot be read.
const char *vpn_bridge_node_id(const char *config_dir);

// All joined networks as JSON, or an error envelope.
const char *vpn_bridge_dns_list(const char *config_dir);

// Imports a one- or two-line network profile and returns the network as JSON, or an
// error envelope.
const char *vpn_bridge_dns_import(const char *config_dir, const char *bundle);

// Verifies a network profile without importing it and returns what it would join as
// JSON, or an error envelope.
const char *vpn_bridge_dns_inspect_profile(const char *config_dir, const char *bundle);

// The network profile for all new devices of a network as JSON, or an error envelope.
const char *vpn_bridge_dns_export_profile(const char *config_dir, const char *root);

// Removes a joined network by root fingerprint and returns a JSON result, or
// an error envelope.
const char *vpn_bridge_dns_remove(const char *config_dir, const char *root);

// Reads, checks and writes the settings documents. Takes and returns JSON, see
// autachi-vpn-mobile/src/settings.rs.
const char *vpn_bridge_settings_request(const char *config_dir, const char *request);

// Frees a string returned by one of the functions above.
void vpn_bridge_free_string(char *ptr);

#endif
