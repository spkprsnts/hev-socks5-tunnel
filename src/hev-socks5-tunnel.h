/*
 ============================================================================
 Name        : hev-socks5-tunnel.h
 Author      : hev <r@hev.cc>
 Copyright   : Copyright (c) 2019 - 2023 hev
 Description : Socks5 Tunnel
 ============================================================================
 */

#ifndef __HEV_SOCKS5_TUNNEL_H__
#define __HEV_SOCKS5_TUNNEL_H__

#include "hev-list.h"

int hev_socks5_tunnel_init (int tun_fd);
void hev_socks5_tunnel_fini (void);

int hev_socks5_tunnel_run (void);
void hev_socks5_tunnel_stop (void);

void hev_socks5_tunnel_stats (size_t *tx_packets, size_t *tx_bytes,
                              size_t *rx_packets, size_t *rx_bytes);

void hev_socks5_tunnel_update_session (HevListNode *node);

/*
 * Decides whether a new TCP connection or UDP flow from the tunnel may be
 * relayed: src is the peer on the tunnel side, dst what it dialed. Addresses
 * are in network byte order, alen is 4 or 16 for both. Zero drops the flow.
 * Called on the tunnel thread, before the session is created.
 */
typedef int (*HevSocks5TunnelFilter) (int proto, const unsigned char *src,
                                      int alen, int src_port,
                                      const unsigned char *dst, int dst_port);

void hev_socks5_tunnel_set_filter (HevSocks5TunnelFilter filter);

#endif /* __HEV_SOCKS5_TUNNEL_H__ */
