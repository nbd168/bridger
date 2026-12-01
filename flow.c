// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (C) 2022 Felix Fietkau <nbd@nbd.name>
 */
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <linux/neighbour.h>
#include "bridger.h"

/*
 * A flow whose hardware offload counter stays put while the BPF fast path
 * keeps forwarding it in software has lost its hardware state. Re-add its
 * offload filter, backing off for a filter that never takes effect.
 */
#define BRIDGER_STALL_PACKETS	1000
#define BRIDGER_STALL_MIN	3
#define BRIDGER_STALL_MAX	60

static struct uloop_timeout flow_update_timer;
unsigned int bridger_flow_offload_restarts;

static int flow_key_cmp(const void *k1, const void *k2, void *ptr)
{
	return memcmp(k1, k2, sizeof(struct bridger_flow_key));
}

static int flow_sort_key_cmp(const void *k1, const void *k2, void *ptr)
{
	const uint64_t *v1 = k1, *v2 = k2;

	if (*v1 != *v2)
		return *v1 < *v2 ? -1 : 1;

	return 0;
}

static AVL_TREE(flows, flow_key_cmp, false, NULL);
static AVL_TREE(sorted_flows, flow_sort_key_cmp, true, NULL);

static void
__bridger_flow_delete(struct bridger_flow *flow)
{
	list_del(&flow->fdb_in_list);
	list_del(&flow->fdb_out_list);
	avl_delete(&sorted_flows, &flow->sort_node);
}

static void
flow_debug_msg(struct bridger_flow *flow, const char *type)
{
	char src[20], dest[20];
	D("%s flow %s@%s -> %s@%s vlan=%d cur_packets=%"PRIu64" avg_packets=%"PRIu64" idle=%d\n", type,
	  strcpy(src, format_macaddr(flow->key.src)),
	  flow->fdb_in->dev->ifname,
	  strcpy(dest, format_macaddr(flow->key.dest)),
	  flow->fdb_out->dev->ifname,
	  flow->key.vlan & BRIDGER_VLAN_ID,
	  flow->cur_packets,
	  flow->avg_packets >> BRIDGER_EWMA_SHIFT,
	  flow->idle);
}

void bridger_flow_delete(struct bridger_flow *flow)
{
	flow_debug_msg(flow, "Delete");
	__bridger_flow_delete(flow);
	avl_delete(&flows, &flow->node);
	bridger_bpf_flow_delete(flow);
	bridger_nl_flow_offload_del(flow);
	free(flow);
}

void bridger_check_pending_flow(struct bridger_flow_key *key,
				struct bridger_pending_flow *val)
{
	struct fdb_entry *fdb_in, *fdb_out;
	struct bridger_flow *flow;
	struct bridge *br;
	char src[20], dest[20];
	struct device *dev;
	struct fdb_key fkey = {};
	uint16_t redirect_flags;
	uint32_t target_port;
	int out_vlan;
	int ret;

	if (!memcmp(key->src, key->dest, ETH_ALEN))
		return;

	dev = device_get(key->ifindex);
	if (!dev || !dev->attached)
		return;

	br = device_get_br(dev);
	if (!br)
		return;

	memcpy(fkey.addr, key->src, ETH_ALEN);
	fkey.vlan = device_vlan_get_input(dev, key->vlan);
	if (fkey.vlan == (uint16_t)-1)
		return;

	fdb_in = fdb_get(br, &fkey);

	if (fdb_in && fdb_in->dev != dev) {
		D("Pending flow disagrees with FDB: %s on %s, packet on %s\n",
		  format_macaddr(fkey.addr), fdb_in->dev->ifname, dev->ifname);
		/*
		 * The kernel reports every port change, so for an entry it
		 * reported, the record is stale or an update is still queued.
		 * Only an entry made from a pending record needs a resync.
		 */
		if (fdb_in->invalidated || fdb_in->kernel_seen)
			return;

		fdb_invalidate(fdb_in);
		bridger_nl_request_resync();
		return;
	}

	if (fdb_in && fdb_in->invalidated) {
		/*
		 * Behind a redirect, the kernel learns only from ARP, ND and
		 * broadcast frames. Invalidation flushed older records (best
		 * effort), so this record confirms the entry.
		 */
		if (!dev->redirect_dev || !fdb_in->kernel_seen)
			return;

		fdb_in->kernel_seen = false;
		fdb_set_device(fdb_in, dev);
	}

	if (dev->redirect_dev) {
		if (!fdb_in) {
			fdb_in = fdb_create(br, &fkey, dev);
			fdb_in->ndm_state = NUD_REACHABLE;
		}

		bridger_nl_fdb_refresh(fdb_in);
	}

	if (key->dest[0] & 1)
		return;

	memcpy(fkey.addr, key->dest, ETH_ALEN);
	fdb_out = fdb_get(br, &fkey);

	if (!fdb_out && fkey.vlan && br->fdb_local_vlan_0) {
		struct fdb_key fkey_vlan0 = fkey;
		fkey_vlan0.vlan = 0;
		fdb_out = fdb_get(br, &fkey_vlan0);
		if (fdb_out && !fdb_out->is_local)
			fdb_out = NULL;
	}

	D("Pending flow on %s: %s -> %s @%d num_packets=%"PRIu64" -> %s\n",
	  dev->ifname,
	  strcpy(src, format_macaddr(key->src)),
	  strcpy(dest, format_macaddr(key->dest)),
	  key->vlan & BRIDGER_VLAN_ID, val->packets,
	  fdb_out ? fdb_out->dev->ifname : "(unknown)");

	if (!fdb_in || !fdb_out || fdb_out->invalidated)
		return;

	if (device_match_phys_switch(fdb_in->dev, fdb_out->dev))
		return;

	if (fdb_in->dev == fdb_out->dev &&
	    !fdb_in->dev->hairpin_mode)
		return;

	if (dev->redirect_dev &&
	    dev->redirect_dev != device_ifindex(fdb_out->dev))
		return;

	if (fdb_in->dev->isolated && fdb_out->dev->isolated)
		return;

	if (bridger_ubus_dev_name_blacklisted(fdb_out->dev))
		return;

	if (!device_vlan_state_forwarding(fdb_in->dev, fkey.vlan))
		return;

	if (!device_vlan_state_forwarding(fdb_out->dev, fkey.vlan))
		return;

	if (!fdb_in->dev->port_forwarding || !fdb_out->dev->port_forwarding)
		return;

	if (device_vlan_has_tunnel(fdb_in->dev, fkey.vlan))
		return;

	if (device_vlan_has_tunnel(fdb_out->dev, fkey.vlan))
		return;

	out_vlan = device_vlan_get_output(fdb_out->dev, fkey.vlan);
	if (out_vlan < 0)
		return;

	target_port = device_ifindex(fdb_out->dev);
	redirect_flags = fdb_out->dev->br ? BPF_F_INGRESS : 0;
	if (!bridge_local_rx && fdb_out->dev->br)
		target_port = 0;

	flow = avl_find_element(&flows, key, flow, node);
	if (flow) {
		flow->cur_packets += val->packets;
		if (flow->fdb_in == fdb_in && flow->fdb_out == fdb_out &&
		    flow->offload.target_port == target_port &&
		    flow->offload.vlan == out_vlan &&
		    flow->offload.redirect_flags == redirect_flags)
			return;

		__bridger_flow_delete(flow);
	} else {
		flow = calloc(1, sizeof(*flow));
		flow->node.key = &flow->key;
		flow->sort_node.key = &flow->avg_packets;
		memcpy(&flow->key, key, sizeof(flow->key));
		bridger_ewma(&flow->avg_packets, val->packets);
		avl_insert(&flows, &flow->node);
	}

	flow->fdb_in = fdb_in;
	list_add(&flow->fdb_in_list, &fdb_in->flows_in);

	flow->fdb_out = fdb_out;
	list_add(&flow->fdb_out_list, &fdb_out->flows_out);

	flow->offload.target_port = target_port;
	flow->offload.vlan = out_vlan;
	flow->offload.redirect_flags = redirect_flags;

	avl_insert(&sorted_flows, &flow->sort_node);

	while ((ret = bridger_bpf_flow_upload(flow)) != 0) {
		struct bridger_flow *victim;

		if (ret != -E2BIG) {
			D("Failed to upload flow: %s\n", strerror(-ret));
			bridger_flow_delete(flow);
			return;
		}

		victim = avl_first_element(&sorted_flows, victim, sort_node);
		if (victim == flow || victim->avg_packets >= flow->avg_packets) {
			bridger_flow_delete(flow);
			return;
		}

		bridger_flow_delete(victim);
	}

	if (!fdb_in->dev->br && !fdb_out->dev->br &&
	    !bridger_mat_dev_is_port(fdb_in->dev) &&
	    !bridger_mat_dev_is_port(fdb_out->dev))
		bridger_nl_flow_offload_add(flow);
	else
		bridger_nl_flow_offload_del(flow);
}

static void
bridger_flow_check_stall(struct bridger_flow *flow, uint64_t sw_packets)
{
	if (!flow->offload_ifindex)
		return;

	if (flow->offload_packets != flow->stall_packets) {
		flow->stall_packets = flow->offload_packets;
		flow->stall_limit = BRIDGER_STALL_MIN;
		flow->stall = 0;
		return;
	}

	if (sw_packets < BRIDGER_STALL_PACKETS) {
		flow->stall = 0;
		return;
	}

	if (!flow->stall_limit)
		flow->stall_limit = BRIDGER_STALL_MIN;

	if (++flow->stall < flow->stall_limit)
		return;

	flow_debug_msg(flow, "Restart stalled offload of");
	bridger_flow_offload_restarts++;
	bridger_nl_flow_offload_add(flow);
	flow->stall_packets = flow->offload_packets;
	flow->stall = 0;
	if (flow->stall_limit < BRIDGER_STALL_MAX)
		flow->stall_limit *= 2;
}

static void
bridger_flow_update_cb(struct uloop_timeout *timeout)
{
	struct bridger_flow *flow, *tmp;
	struct fdb_entry *f;
	struct device *dev;

	device_reset_offload_update();

	avl_for_each_element(&devices, dev, node) {
		if (!dev->br)
			continue;

		avl_for_each_element(&dev->br->fdb, f, node)
			f->updated = false;
	}

	avl_for_each_element_safe(&flows, flow, node, tmp) {
		uint64_t sw_packets = flow->offload.packets;

		avl_delete(&sorted_flows, &flow->sort_node);
		bridger_bpf_flow_update(flow);
		bridger_nl_flow_offload_update(flow);
		sw_packets = flow->offload.packets - sw_packets;
		bridger_ewma(&flow->avg_packets, flow->cur_packets);
		avl_insert(&sorted_flows, &flow->sort_node);

		flow_debug_msg(flow, "Update");

		if (flow->cur_packets)
			flow->idle = 0;
		else if (++flow->idle >= 30) {
			bridger_flow_delete(flow);
			continue;
		}

		flow->cur_packets = 0;

		if (flow->idle)
			continue;

		bridger_flow_check_stall(flow, sw_packets);
		bridger_nl_fdb_refresh(flow->fdb_in);
	}

	uloop_timeout_set(timeout, 1000);
}

int bridger_flow_init(void)
{
	flow_update_timer.cb = bridger_flow_update_cb;
	bridger_flow_update_cb(&flow_update_timer);

	return 0;
}
