// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (C) 2022 Felix Fietkau <nbd@nbd.name>
 */
#define _GNU_SOURCE
#include <poll.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <netinet/if_ether.h>
#include <netlink/msg.h>
#include <netlink/attr.h>
#include <netlink/socket.h>
#include <linux/rtnetlink.h>
#include <linux/if_bridge.h>
#include <linux/pkt_cls.h>
#include <linux/gen_stats.h>
#include <linux/tc_act/tc_vlan.h>
#include <linux/tc_act/tc_mirred.h>
#include <errno.h>
#include "bridger.h"

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP 0x10000
#endif

#ifndef BR_BOOLOPT_FDB_LOCAL_VLAN_0
#define BR_BOOLOPT_FDB_LOCAL_VLAN_0 4
#endif

static struct nl_sock *event_sock, *cmd_sock;
static struct uloop_fd event_fd;
static struct uloop_timeout resync_timer;
static bool has_flow_offload;
static bool ignore_errors;
static bool recv_idle;

static int offload_handle_cmp(const void *k1, const void *k2, void *ptr)
{
	uint32_t v1 = (uint32_t)(uintptr_t)k1;
	uint32_t v2 = (uint32_t)(uintptr_t)k2;

	return memcmp(&v1, &v2, sizeof(v1));
}

static AVL_TREE(offload_flows, offload_handle_cmp, false, NULL);

static void
newlink_add_vlan(struct device *dev, const struct bridge_vlan_info *vinfo,
		 uint16_t vid)
{
	struct vlan *v;

	v = &dev->vlan[dev->n_vlans++];
	v->id = vid;
	v->untagged = !!(vinfo->flags & BRIDGE_VLAN_INFO_UNTAGGED);
	v->pvid = !!(vinfo->flags & BRIDGE_VLAN_INFO_PVID);
	v->forwarding = 1;
	if (v->pvid)
		dev->pvid = vid;

	D("Add vlan %s%s%d to device %s\n",
	  v->untagged ? "untaggged " : "",
	  v->pvid ? "pvid " : "",
	  v->id, dev->ifname);
}


static void
handle_newlink_brvlan(struct device *dev, struct nlattr *info)
{
	struct nlattr *tb[__IFLA_BRIDGE_VLAN_TUNNEL_MAX];
	const struct bridge_vlan_info *vinfo;
	struct vlan *old_vlan = dev->vlan;
	int old_n_vlans = dev->n_vlans;
	struct nlattr *cur;
	uint16_t vid_start = 0;
	int start = 0, end = 0;
	int n_vlan = 0;
	int rem;
	int i, j;

	D("Update vlans on device %s\n", dev->ifname);

	nla_for_each_nested(cur, info, rem) {
		if (nla_type(cur) != IFLA_BRIDGE_VLAN_INFO)
			continue;

		vinfo = nla_data(cur);
		if (vinfo->flags & BRIDGE_VLAN_INFO_RANGE_BEGIN) {
			vid_start = vinfo->vid;
			continue;
		}

		if (vinfo->flags & BRIDGE_VLAN_INFO_RANGE_END) {
			n_vlan += vinfo->vid - vid_start + 1;
			continue;
		}

		n_vlan++;
	}

	dev->vlan = calloc(n_vlan, sizeof(*dev->vlan));
	dev->n_vlans = 0;
	dev->pvid = 0;

	nla_for_each_nested(cur, info, rem) {
		if (nla_type(cur) != IFLA_BRIDGE_VLAN_INFO)
			continue;

		vinfo = nla_data(cur);
		if (vinfo->flags & BRIDGE_VLAN_INFO_RANGE_BEGIN) {
			vid_start = vinfo->vid;
			continue;
		}

		if (vinfo->flags & BRIDGE_VLAN_INFO_RANGE_END) {
			while (vid_start <= vinfo->vid)
				newlink_add_vlan(dev, vinfo, vid_start++);
			continue;
		}

		newlink_add_vlan(dev, vinfo, vinfo->vid);
	}


	nla_for_each_nested(cur, info, rem) {
		uint16_t flags;
		int cur_id;

		if (nla_type(cur) != IFLA_BRIDGE_VLAN_TUNNEL_INFO)
			continue;

		nla_parse_nested(tb, IFLA_BRIDGE_VLAN_TUNNEL_MAX, cur, NULL);
		if (!tb[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS] ||
		    !tb[IFLA_BRIDGE_VLAN_TUNNEL_VID])
			continue;

		flags = nla_get_u16(tb[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS]);
		cur_id = nla_get_u16(tb[IFLA_BRIDGE_VLAN_TUNNEL_VID]);

		switch (flags) {
		case BRIDGE_VLAN_INFO_RANGE_BEGIN:
			start = cur_id;
			continue;
		case 0:
			start = cur_id;
			fallthrough;
		case BRIDGE_VLAN_INFO_RANGE_END:
			end = cur_id;
			break;
		default:
			continue;
		}

		for (i = 0; i < dev->n_vlans; i++)
			if (dev->vlan[i].id >= start &&
			    dev->vlan[i].id <= end)
				dev->vlan[i].tunnel = 1;
	}

	for (i = 0; i < dev->n_vlans; i++)
		for (j = 0; j < old_n_vlans; j++) {
			if (dev->vlan[i].id != old_vlan[j].id)
				continue;

			dev->vlan[i].forwarding = old_vlan[j].forwarding;
			break;
		}

	free(old_vlan);
}

static void
handle_newlink(struct nlmsghdr *nh)
{
	struct ifinfomsg *ifi = NLMSG_DATA(nh);
	struct nlattr *tb[__IFLA_MAX];
	struct nlattr *tbi[__IFLA_INFO_MAX] = {};
	struct nlattr *tbd[__IFLA_BR_MAX];
	struct nlattr *tbp[__IFLA_BRPORT_MAX] = {};
	struct nlattr *cur;
	enum device_type type = DEVICE_TYPE_ETHERNET;
	struct device *dev;

	if (ifi->ifi_family != PF_BRIDGE &&
	    ifi->ifi_family != AF_UNSPEC)
		return;

	nlmsg_parse(nh, sizeof(struct ifinfomsg), tb, __IFLA_MAX - 1, NULL);
	if (!tb[IFLA_IFNAME] || tb[IFLA_WIRELESS])
		return;

	if (tb[IFLA_LINKINFO])
		nla_parse_nested(tbi, IFLA_INFO_MAX, tb[IFLA_LINKINFO], NULL);

	if (tb[IFLA_PROTINFO])
		nla_parse_nested(tbp, IFLA_BRPORT_MAX, tb[IFLA_PROTINFO], NULL);

	if (tbi[IFLA_INFO_KIND])
		type = device_lookup_type(nla_data(tbi[IFLA_INFO_KIND]));

	if (ifi->ifi_family == AF_UNSPEC || tbi[IFLA_INFO_KIND]) {
		dev = device_create(ifi->ifi_index, type, nla_data(tb[IFLA_IFNAME]));
	} else {
		dev = device_get(ifi->ifi_index);
		if (!dev)
			return;
	}

	dev->resync_seen = true;
	dev->carrier = !!(ifi->ifi_flags & IFF_LOWER_UP);

	if ((cur = tb[IFLA_ADDRESS]) != NULL &&
	    nla_len(cur) == ETH_ALEN)
		memcpy(dev->addr, nla_data(cur), ETH_ALEN);

	if (tb[IFLA_MASTER])
		dev->master_ifindex = nla_get_u32(tb[IFLA_MASTER]);
	else
		dev->master_ifindex = 0;

	if (ifi->ifi_family == PF_BRIDGE) {
		if (tb[IFLA_AF_SPEC])
			handle_newlink_brvlan(dev, tb[IFLA_AF_SPEC]);
	} else {
		if ((cur = tb[IFLA_PHYS_SWITCH_ID]) != NULL &&
			nla_len(cur) <= sizeof(dev->phys_switch_id)) {
			memcpy(dev->phys_switch_id, nla_data(cur), nla_len(cur));
			dev->phys_switch_id_len = nla_len(cur);
		} else {
			dev->phys_switch_id_len = 0;
		}
	}

	if (tbi[IFLA_INFO_DATA] && type == DEVICE_TYPE_BRIDGE) {
		struct nlattr *cur;

		nla_parse_nested(tbd, IFLA_BR_MAX, tbi[IFLA_INFO_DATA], NULL);

		if ((cur = tbd[IFLA_BR_VLAN_FILTERING]) != NULL)
			dev->br->vlan_enabled = nla_get_u8(cur);
		if ((cur = tbd[IFLA_BR_VLAN_PROTOCOL]) != NULL)
			dev->br->vlan_proto = ntohs(nla_get_u16(cur));
		if ((cur = tbd[IFLA_BR_MULTI_BOOLOPT]) != NULL) {
			const struct br_boolopt_multi *bm = nla_data(cur);
			dev->br->fdb_local_vlan_0 = !!(bm->optval & (1 << BR_BOOLOPT_FDB_LOCAL_VLAN_0));
		}
	}

	if (tbp[IFLA_BRPORT_MODE])
		dev->hairpin_mode = nla_get_u8(tbp[IFLA_BRPORT_MODE]);

	if (tbp[IFLA_BRPORT_ISOLATED])
		dev->isolated = nla_get_u8(tbp[IFLA_BRPORT_ISOLATED]);

	if (tbp[IFLA_BRPORT_STATE]) {
		uint8_t state = nla_get_u8(tbp[IFLA_BRPORT_STATE]);
		dev->port_forwarding = (state == BR_STATE_FORWARDING);
	}

	device_update(dev);
}

static void
handle_dellink(struct nlmsghdr *nh)
{
	struct ifinfomsg *ifi = NLMSG_DATA(nh);
	struct device *dev;

	dev = device_get(ifi->ifi_index);
	if (!dev)
		return;

	switch (ifi->ifi_family) {
	case AF_UNSPEC:
		device_free(dev);
		break;
	case PF_BRIDGE:
		handle_newlink(nh);
		break;
	}
}

static void
handle_vlan_entry(struct device *dev, struct nlattr *attr)
{
	struct nlattr *tb[BRIDGE_VLANDB_ENTRY_MAX + 1];
	const struct bridge_vlan_info *vinfo;
	uint16_t vid, vid_end;
	uint8_t state;
	bool forwarding;
	int i;

	nla_parse_nested(tb, BRIDGE_VLANDB_ENTRY_MAX, attr, NULL);
	if (!tb[BRIDGE_VLANDB_ENTRY_INFO])
		return;

	vinfo = nla_data(tb[BRIDGE_VLANDB_ENTRY_INFO]);
	vid = vid_end = vinfo->vid;
	if (tb[BRIDGE_VLANDB_ENTRY_RANGE])
		vid_end = nla_get_u16(tb[BRIDGE_VLANDB_ENTRY_RANGE]);

	if (tb[BRIDGE_VLANDB_ENTRY_STATE])
		state = nla_get_u8(tb[BRIDGE_VLANDB_ENTRY_STATE]);
	else
		state = BR_STATE_FORWARDING;

	forwarding = (state == BR_STATE_FORWARDING);

	for (i = 0; i < dev->n_vlans; i++) {
		if (dev->vlan[i].id < vid || dev->vlan[i].id > vid_end)
			continue;

		if (dev->vlan[i].forwarding == forwarding)
			continue;

		dev->vlan[i].forwarding = forwarding;
		D("Update vlan %d state=%d on device %s\n",
		  dev->vlan[i].id, state, dev->ifname);

		if (!forwarding)
			device_clear_vlan_flows(dev, dev->vlan[i].id);
	}
}

static void
handle_vlan(struct nlmsghdr *nh)
{
	struct br_vlan_msg *bvm = NLMSG_DATA(nh);
	struct nlattr *cur;
	struct device *dev;
	int rem;

	dev = device_get(bvm->ifindex);
	if (!dev || !dev->vlan)
		return;

	nla_for_each_attr(cur, nlmsg_attrdata(nh, sizeof(struct br_vlan_msg)),
			  nlmsg_attrlen(nh, sizeof(struct br_vlan_msg)), rem) {
		if (nla_type(cur) != BRIDGE_VLANDB_ENTRY)
			continue;

		handle_vlan_entry(dev, cur);
	}
}

static void
handle_neigh(struct nlmsghdr *nh, bool add)
{
	struct ndmsg *r = NLMSG_DATA(nh);
	struct nlattr *tb[__NDA_MAX];
	struct fdb_key key = {};
	struct fdb_entry *f;
	struct device *dev, *mdev;
	struct bridge *br;
	const uint8_t *addr;

	if (r->ndm_family != AF_BRIDGE)
		return;

	if (add && r->ndm_state == NUD_STALE)
		return;

	nlmsg_parse(nh, sizeof(struct ndmsg), tb, NDA_MAX, NULL);
	if (!tb[NDA_LLADDR])
		return;

	addr = nla_data(tb[NDA_LLADDR]);
	if (addr[0] & 1) /* skip multicast */
		return;

	dev = device_get(r->ndm_ifindex);
	if (!dev)
		return;

	br = dev->br;
	if (tb[NDA_MASTER]) {
		mdev = device_get(nla_get_u32(tb[NDA_MASTER]));
		if (!mdev)
			return;

		br = mdev->br;
	}

	if (!br)
		return;

	memcpy(key.addr, addr, sizeof(key.addr));
	if (tb[NDA_VLAN])
		key.vlan = nla_get_u16(tb[NDA_VLAN]);

	if (!add) {
		f = fdb_get(br, &key);
		if (f && f->dev == dev)
			fdb_schedule_delete(f);
		return;
	}

	if (r->ndm_state == NUD_PERMANENT && !dev->br)
		return;

	f = fdb_create(br, &key, dev);
	f->ndm_state = r->ndm_state;
	f->is_local = (r->ndm_state == NUD_PERMANENT);
	f->resync_seen = true;
	f->kernel_seen = true;
}

static void
handle_filter(struct nlmsghdr *nh)
{
	struct tcmsg *t = NLMSG_DATA(nh);
	struct nlattr *tb[__TCA_MAX];
	struct nlattr *tbf[__TCA_FLOWER_MAX];
	struct nlattr *tba[__TCA_ACT_MAX];
	struct nlattr *tbm[__TCA_MIRRED_MAX];
	struct nlattr *tbs[__TCA_STATS_MAX];
	struct nlattr *cur;
	struct bridger_flow *flow;
	const struct tcf_t *tm;
	const void *key;
	int prio = t->tcm_info >> 16;
	int hz = sysconf(_SC_CLK_TCK);
	int idle;
	int rem;

	if (t->tcm_parent != TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS) ||
	    prio < BRIDGER_PRIO_OFFLOAD_START ||
	    prio > BRIDGER_PRIO_OFFLOAD_END || !t->tcm_handle)
		return;

	nlmsg_parse(nh, sizeof(struct tcmsg), tb, TCA_MAX, NULL);
	if (!tb[TCA_KIND] || !tb[TCA_OPTIONS])
		return;

	if (strcmp(nla_data(tb[TCA_KIND]), "flower") != 0)
		return;

	key = (const void *)(uintptr_t)t->tcm_handle;
	flow = avl_find_element(&offload_flows, key, flow, offload_node);
	if (!flow)
		return;

	nla_parse_nested(tbf, TCA_FLOWER_MAX, tb[TCA_OPTIONS], NULL);
	if (!tbf[TCA_FLOWER_ACT])
		return;

	nla_for_each_nested(cur, tbf[TCA_FLOWER_ACT], rem) {
		nla_parse_nested(tba, TCA_ACT_MAX, cur, NULL);
		if (!tba[TCA_ACT_KIND] || !tba[TCA_ACT_STATS] ||
		    !tba[TCA_ACT_OPTIONS])
			continue;

		if (strcmp(nla_data(tba[TCA_ACT_KIND]), "mirred") != 0)
			continue;

		goto check_action;
	}
	return;

check_action:
	nla_parse_nested(tbm, TCA_MIRRED_MAX, tba[TCA_ACT_OPTIONS], NULL);
	if (!tbm[TCA_MIRRED_TM])
		return;

	tm = (const struct tcf_t *)nla_data(tbm[TCA_MIRRED_TM]);
	idle = tm->lastuse / hz;
	if (idle < flow->idle)
		flow->idle = idle;

	if (tba[TCA_ACT_STATS]) {
		uint64_t packets;

		nla_parse_nested(tbs, TCA_STATS_MAX, tba[TCA_ACT_STATS], NULL);

		if (tbs[TCA_STATS_PKT64])
			packets = nla_get_u64(tbs[TCA_STATS_PKT64]);
		else if (tbs[TCA_STATS_BASIC])
			packets = ((struct gnet_stats_basic *)nla_data(tbs[TCA_STATS_BASIC]))->packets;
		else
			return;

		flow->cur_packets += packets - flow->offload_packets;
		flow->offload_packets = packets;
	}
}

static int
bridger_nl_cmd_cb(struct nl_msg *msg, void *arg)
{
	struct nlmsghdr *nh = nlmsg_hdr(msg);

	switch (nh->nlmsg_type) {
	case RTM_NEWTFILTER:
		handle_filter(nh);
		break;
	default:
		break;
	}

	return NL_SKIP;
}

static int
bridger_nl_event_cb(struct nl_msg *msg, void *arg)
{
	struct nlmsghdr *nh = nlmsg_hdr(msg);

	recv_idle = false;
	switch (nh->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_SETLINK:
		handle_newlink(nh);
		break;
	case RTM_DELLINK:
		handle_dellink(nh);
		break;
	case RTM_NEWVLAN:
		handle_vlan(nh);
		break;
	case RTM_NEWNEIGH:
		handle_neigh(nh, true);
		break;
	case RTM_DELNEIGH:
		handle_neigh(nh, false);
		break;
	default:
		break;
	}

	return NL_SKIP;
}

void bridger_nl_request_resync(void)
{
	if (!resync_timer.pending)
		uloop_timeout_set(&resync_timer, 1);
}

static void
bridger_nl_sock_cb(struct uloop_fd *fd, unsigned int events)
{
	int ret;

	do {
		recv_idle = true;
		ret = nl_recvmsgs_default(event_sock);
		if (ret == -NLE_NOMEM)
			bridger_nl_request_resync();
	} while (!recv_idle);
}

static bool resync_done;
static bool resync_error;
static uint32_t resync_seq;

static int
bridger_nl_resync_finish_cb(struct nl_msg *msg, void *arg)
{
	struct nlmsghdr *nh = nlmsg_hdr(msg);

	if (nh->nlmsg_seq != resync_seq)
		return NL_SKIP;

	if (nh->nlmsg_flags & NLM_F_DUMP_INTR)
		resync_error = true;

	resync_done = true;
	return NL_STOP;
}

static int
bridger_nl_resync_error_cb(struct sockaddr_nl *nla, struct nlmsgerr *err,
			   void *arg)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *)err - 1;

	if (nlh->nlmsg_seq != resync_seq)
		return NL_SKIP;

	resync_error = true;
	resync_done = true;
	return NL_STOP;
}

static int
bridger_nl_resync_wait(void)
{
	struct pollfd pfd = {
		.fd = nl_socket_get_fd(event_sock),
		.events = POLLIN,
	};
	struct nl_cb *cb;
	int ret = 0;

	cb = nl_cb_clone(nl_socket_get_cb(event_sock));
	if (!cb)
		return -1;

	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, bridger_nl_resync_finish_cb, NULL);
	nl_cb_err(cb, NL_CB_CUSTOM, bridger_nl_resync_error_cb, NULL);

	resync_done = false;
	resync_error = false;

	while (!resync_done) {
		if (poll(&pfd, 1, 1000) <= 0) {
			ret = -1;
			break;
		}

		ret = nl_recvmsgs(event_sock, cb);
		if (ret < 0)
			break;
	}

	nl_cb_put(cb);

	if (ret < 0 || resync_error)
		return -1;

	return 0;
}

static int
bridger_nl_resync_request(struct nl_msg *msg)
{
	int ret;

	ret = nl_send_auto_complete(event_sock, msg);
	resync_seq = nlmsg_hdr(msg)->nlmsg_seq;
	nlmsg_free(msg);
	if (ret < 0)
		return -1;

	return bridger_nl_resync_wait();
}

static int bridger_refresh_linkinfo(void)
{
	static struct ifinfomsg llmsg = { .ifi_family = PF_BRIDGE };
	struct nl_msg *msg;

	msg = nlmsg_alloc_simple(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP);
	nlmsg_append(msg, &llmsg, sizeof(llmsg), 0);
	nla_put_u32(msg, IFLA_EXT_MASK, RTEXT_FILTER_BRVLAN);

	return bridger_nl_resync_request(msg);
}

int bridger_nl_bpf_attach(int ifindex, int fd, unsigned int prio, bool ingress)
{
	DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook,
			    .attach_point = ingress ? BPF_TC_INGRESS : BPF_TC_EGRESS,
			    .ifindex = ifindex);
	DECLARE_LIBBPF_OPTS(bpf_tc_opts, attach_ingress,
			    .flags = BPF_TC_F_REPLACE,
			    .handle = 1,
			    .priority = prio);

	bpf_tc_hook_create(&hook);
	attach_ingress.prog_fd = fd;

	return bpf_tc_attach(&hook, &attach_ingress);
}

void bridger_nl_bpf_detach(int ifindex, unsigned int prio, bool ingress)
{
	struct tcmsg tcmsg = {
		.tcm_parent = TC_H_MAKE(TC_H_CLSACT, ingress ? TC_H_MIN_INGRESS :
						     TC_H_MIN_EGRESS),
		.tcm_family = AF_UNSPEC,
		.tcm_ifindex = ifindex,
		.tcm_info = TC_H_MAKE(prio << 16, 0),
	};
	struct nl_msg *msg;

	msg = nlmsg_alloc_simple(RTM_DELTFILTER, NLM_F_REQUEST);
	nlmsg_append(msg, &tcmsg, sizeof(tcmsg), NLMSG_ALIGNTO);
	nl_send_auto_complete(cmd_sock, msg);
	nlmsg_free(msg);
	ignore_errors = true;
	nl_wait_for_ack(cmd_sock);
	ignore_errors = false;
}

static void
bridger_nl_device_clear_offload(struct device *dev)
{
	int i;

	for (i = BRIDGER_PRIO_OFFLOAD_START; i <= BRIDGER_PRIO_OFFLOAD_END; i++)
		bridger_nl_bpf_detach(device_ifindex(dev), i, true);
}

static void
bridger_nl_device_cleanup(struct device *dev)
{
	bridger_nl_device_clear_offload(dev);
	dev->cleanup = false;

	while ((dev = dev->offload_dev) != NULL) {
		if (!dev->cleanup)
			continue;

		bridger_nl_device_clear_offload(dev);
		dev->cleanup = false;
	}
}

static void
bridger_nl_device_prepare(struct device *dev)
{
	struct tcmsg tcmsg = {
		.tcm_parent = TC_H_CLSACT,
		.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0),
		.tcm_family = AF_UNSPEC,
		.tcm_ifindex = device_ifindex(dev),
	};
	struct nl_msg *msg;

	if (dev->has_clsact)
		return;

	dev->has_clsact = true;
	msg = nlmsg_alloc_simple(RTM_NEWQDISC, NLM_F_CREATE | NLM_F_EXCL);
	nlmsg_append(msg, &tcmsg, sizeof(tcmsg), NLMSG_ALIGNTO);
	nla_put_string(msg, TCA_KIND, "clsact");
	nl_send_auto_complete(cmd_sock, msg);
	nlmsg_free(msg);
	ignore_errors = true;
	nl_wait_for_ack(cmd_sock);
	ignore_errors = false;
}

static uint16_t
bridger_nl_offload_prio(uint16_t vlan)
{
	switch (vlan & BRIDGER_VLAN_FLAGS) {
	case BRIDGER_VLAN_PRESENT | BRIDGER_VLAN_TYPE_AD:
		return BRIDGER_PRIO_OFFLOAD_8021AD;
	case BRIDGER_VLAN_PRESENT:
		return BRIDGER_PRIO_OFFLOAD_8021Q;
	default:
		return BRIDGER_PRIO_OFFLOAD_UNTAG;
	}
}

static uint16_t
bridger_vlan_proto(uint16_t vlan)
{
	switch (vlan & BRIDGER_VLAN_FLAGS) {
	case BRIDGER_VLAN_PRESENT | BRIDGER_VLAN_TYPE_AD:
		return cpu_to_be16(ETH_P_8021AD);
	case BRIDGER_VLAN_PRESENT:
		return cpu_to_be16(ETH_P_8021Q);
	default:
		return cpu_to_be16(ETH_P_ALL);
	}
}

static uint32_t bridger_nl_flow_handle(struct bridger_flow *flow)
{
	return (uint32_t)((uintptr_t)flow >> 3);
}

/*
 * A DSA user port of a VLAN filtering bridge receives untagged frames, but
 * on the conduit the same frames still carry the port's PVID tag behind the
 * switch tag. Hardware matching on the conduit uses that tag, so a rule
 * placed there has to name it.
 */
static uint16_t
bridger_nl_offload_match_vlan(struct bridger_flow *flow, struct device *dev)
{
	struct device *in = flow->fdb_in->dev;
	struct bridge *br = device_get_br(in);

	if (flow->key.vlan & BRIDGER_VLAN_PRESENT)
		return flow->key.vlan;

	if (dev == in || !in->phys_switch_id_len)
		return flow->key.vlan;

	if (!br || !br->vlan_enabled || br->vlan_proto != ETH_P_8021Q)
		return flow->key.vlan;

	if (in->pvid <= 0 || in->pvid > BRIDGER_VLAN_ID)
		return flow->key.vlan;

	return BRIDGER_VLAN_PRESENT | in->pvid;
}

static struct nl_msg *
bridger_nl_flow_offload_msg(struct bridger_flow *flow, uint16_t vlan,
			    int ifindex, int cmd)
{
	struct tcmsg tcmsg = {
		.tcm_parent = TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS),
		.tcm_family = AF_UNSPEC,
		.tcm_ifindex = ifindex,
		.tcm_handle = bridger_nl_flow_handle(flow),
	};
	unsigned int flags = NLM_F_REQUEST;
	unsigned int prio, proto;
	struct nl_msg *msg;

	prio = bridger_nl_offload_prio(vlan);
	proto = bridger_vlan_proto(vlan);
	tcmsg.tcm_info = TC_H_MAKE(prio << 16, proto);

	if (cmd == RTM_NEWTFILTER)
		flags |= NLM_F_CREATE | NLM_F_EXCL;

	msg = nlmsg_alloc_simple(cmd, flags);
	nlmsg_append(msg, &tcmsg, sizeof(tcmsg), NLMSG_ALIGNTO);
	nla_put_string(msg, TCA_KIND, "flower");

	return msg;
}

static int
__bridger_nl_flow_offload_add(struct bridger_flow *flow, struct device *dev,
			      uint16_t vlan)
{
	uint8_t mask[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	static const struct nla_bitfield32 hw_stats = {
		.value = TCA_ACT_HW_STATS_IMMEDIATE,
		.selector = TCA_ACT_HW_STATS_IMMEDIATE,
	};
	struct tc_mirred m = {
		.ifindex = device_ifindex(flow->fdb_out->dev),
		.eaction = TCA_EGRESS_REDIR,
	};
	struct nlattr *opts, *acts, *act, *aopt;
	struct nl_msg *msg;
	int act_index = 0;
	int ifindex;
	int proto;

	bridger_nl_device_prepare(dev);

	ifindex = device_ifindex(dev);
	proto = bridger_vlan_proto(vlan);
	msg = bridger_nl_flow_offload_msg(flow, vlan, ifindex, RTM_NEWTFILTER);

	opts = nla_nest_start(msg, TCA_OPTIONS);

	nla_put_u32(msg, TCA_FLOWER_FLAGS, TCA_CLS_FLAGS_SKIP_SW);
	nla_put_string(msg, TCA_FLOWER_INDEV, dev->ifname);
	if (vlan & BRIDGER_VLAN_PRESENT)
		nla_put_u16(msg, TCA_FLOWER_KEY_VLAN_ID, vlan & BRIDGER_VLAN_ID);
	nla_put(msg, TCA_FLOWER_KEY_ETH_SRC, ETH_ALEN, flow->key.src);
	nla_put(msg, TCA_FLOWER_KEY_ETH_SRC_MASK, ETH_ALEN, mask);
	nla_put(msg, TCA_FLOWER_KEY_ETH_DST, ETH_ALEN, flow->key.dest);
	nla_put(msg, TCA_FLOWER_KEY_ETH_DST_MASK, ETH_ALEN, mask);
	if (vlan & BRIDGER_VLAN_PRESENT)
		nla_put_u16(msg, TCA_FLOWER_KEY_ETH_TYPE, proto);

	acts = nla_nest_start(msg, TCA_FLOWER_ACT);

	if (vlan != flow->offload.vlan) {
		if (vlan & BRIDGER_VLAN_PRESENT) {
			static const struct tc_vlan tcv = {
				.action = TC_ACT_PIPE,
				.v_action = TCA_VLAN_ACT_POP,
			};
			act = nla_nest_start(msg, ++act_index);
			nla_put_string(msg, TCA_ACT_KIND, "vlan");

			aopt = nla_nest_start(msg, TCA_ACT_OPTIONS);
			nla_put(msg, TCA_VLAN_PARMS, sizeof(tcv), &tcv);
			nla_nest_end(msg, aopt);
			nla_nest_end(msg, act);
		}

		if (flow->offload.vlan & BRIDGER_VLAN_PRESENT) {
			static const struct tc_vlan tcv = {
				.action = TC_ACT_PIPE,
				.v_action = TCA_VLAN_ACT_PUSH,
			};
			act = nla_nest_start(msg, ++act_index);
			nla_put_string(msg, TCA_ACT_KIND, "vlan");

			aopt = nla_nest_start(msg, TCA_ACT_OPTIONS);
			nla_put(msg, TCA_VLAN_PARMS, sizeof(tcv), &tcv);

			nla_put_u16(msg, TCA_VLAN_PUSH_VLAN_ID,
				   flow->offload.vlan & BRIDGER_VLAN_ID);
			nla_put_u16(msg, TCA_VLAN_PUSH_VLAN_PROTOCOL,
				    bridger_vlan_proto(flow->offload.vlan));

			nla_nest_end(msg, aopt);
			nla_nest_end(msg, act);
		}
	}

	act = nla_nest_start(msg, ++act_index);
	nla_put_string(msg, TCA_ACT_KIND, "mirred");

	nla_put(msg, TCA_ACT_HW_STATS, sizeof(hw_stats), &hw_stats);
	aopt = nla_nest_start(msg, TCA_ACT_OPTIONS);
	nla_put(msg, TCA_MIRRED_PARMS, sizeof(m), &m);
	nla_nest_end(msg, aopt);
	nla_nest_end(msg, act);

	nla_nest_end(msg, acts);

	nla_nest_end(msg, opts);

	nl_send_auto_complete(cmd_sock, msg);
	nlmsg_free(msg);

	return nl_wait_for_ack(cmd_sock);
}

int bridger_nl_flow_offload_add(struct bridger_flow *flow)
{
	struct device *dev;
	unsigned int i;
	uint16_t vlan = 0;
	int ifindex;
	int ret = -1;

	if (!has_flow_offload)
		return -EOPNOTSUPP;

	if (flow->offload_ifindex)
		bridger_nl_flow_offload_del(flow);

	/*
	 * A DSA user port cannot redirect to a device behind its conduit.
	 * Flows between two ports of the same switch are skipped earlier, so
	 * an offloaded flow always leaves the switch through its conduit.
	 * Start at the lowest device of the chain and fall back upwards.
	 */
	for (i = device_offload_chain_len(flow->fdb_in->dev); i > 0; i--) {
		dev = device_offload_chain_get(flow->fdb_in->dev, i - 1);
		ifindex = device_ifindex(dev);
		vlan = bridger_nl_offload_match_vlan(flow, dev);
		ret = __bridger_nl_flow_offload_add(flow, dev, vlan);
		D("Add flow on %s match vlan=%d: %s\n", dev->ifname,
		  vlan & BRIDGER_VLAN_ID,
		  ret ? nl_geterror(ret) : "Success");
		if (!ret)
			break;
	}

	if (ret)
		return ret;

	flow->offload_ifindex = ifindex;
	flow->offload_match_vlan = vlan;
	flow->offload_node.key = (void *)(uintptr_t)bridger_nl_flow_handle(flow);
	avl_insert(&offload_flows, &flow->offload_node);

	return 0;
}

void bridger_nl_flow_offload_update(struct bridger_flow *flow)
{
	struct tcmsg tcmsg = {
		.tcm_parent = TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS),
		.tcm_family = AF_UNSPEC,
		.tcm_ifindex = flow->offload_ifindex,
	};
	struct nl_msg *msg;
	struct device *dev;

	if (!has_flow_offload)
		return;

	if (!flow->offload_ifindex)
		return;

	dev = device_get(flow->offload_ifindex);
	if (!dev)
		return;

	if (!dev->offload_update)
		return;

	dev->offload_update = false;
	msg = nlmsg_alloc_simple(RTM_GETTFILTER, NLM_F_REQUEST | NLM_F_DUMP);
	nlmsg_append(msg, &tcmsg, sizeof(tcmsg), NLMSG_ALIGNTO);
	nl_send_auto_complete(cmd_sock, msg);
	nlmsg_free(msg);
	nl_wait_for_ack(cmd_sock);
}

void bridger_nl_flow_offload_del(struct bridger_flow *flow)
{
	struct nl_msg *msg;
	int ifindex;

	if (!has_flow_offload)
		return;

	ifindex = flow->offload_ifindex;
	if (!ifindex)
		return;

	avl_delete(&offload_flows, &flow->offload_node);
	flow->offload_ifindex = 0;
	msg = bridger_nl_flow_offload_msg(flow, flow->offload_match_vlan,
					  ifindex, RTM_DELTFILTER);
	nl_send_auto_complete(cmd_sock, msg);
	nlmsg_free(msg);

	ignore_errors = true;
	nl_wait_for_ack(cmd_sock);
	ignore_errors = false;

	flow->offload_packets = 0;
}

int bridger_nl_device_attach(struct device *dev, bool tx)
{
	int fd = tx ? bridger_bpf_tx_prog_fd : bridger_bpf_prog_fd;
	int ret;

	bridger_nl_device_detach(dev, tx);

	ret = bridger_nl_bpf_attach(device_ifindex(dev), fd, BRIDGER_PRIO_BPF,
				    !tx && !dev->br);
	if (ret)
		return ret;

	return 0;
}

void bridger_nl_device_detach(struct device *dev, bool tx)
{
	bridger_nl_bpf_detach(device_ifindex(dev), BRIDGER_PRIO_BPF,
			      !tx && !dev->br);
	if (tx)
		return;

	bridger_nl_device_cleanup(dev);
}

int bridger_nl_fdb_refresh(struct fdb_entry *f)
{
	struct ndmsg ndmsg = {
		.ndm_family = PF_BRIDGE,
		.ndm_flags = NTF_USE | NTF_MASTER,
		.ndm_state = f->ndm_state,
	};
	struct nl_msg *msg;
	int ret;

	if (!f->dev || f->invalidated || f->updated ||
	    (f->ndm_state & NUD_PERMANENT))
		return 0;

	ndmsg.ndm_ifindex = device_ifindex(f->dev);
	msg = nlmsg_alloc_simple(RTM_NEWNEIGH, NLM_F_REQUEST);
	nlmsg_append(msg, &ndmsg, sizeof(ndmsg), NLMSG_ALIGNTO);
	if (f->key.vlan)
		nla_put_u16(msg, NDA_VLAN, f->key.vlan);
	nla_put(msg, NDA_LLADDR, ETH_ALEN, f->key.addr);
	nl_send_auto_complete(cmd_sock, msg);
	nlmsg_free(msg);

	f->updated = true;

	ret = nl_wait_for_ack(cmd_sock);
	if (ret)
		D("Failed to refresh fdb entry %s vid=%d @%s ret=%d\n",
		  format_macaddr(f->key.addr), f->key.vlan, f->dev->ifname, ret);

	return ret;
}

static int
bridge_nl_error_cb(struct sockaddr_nl *nla, struct nlmsgerr *err,
		   void *arg)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *) err - 1;
	struct nlattr *tb[NLMSGERR_ATTR_MAX + 1];
	struct nlattr *attrs;
	int ack_len = sizeof(*nlh) + sizeof(int) + sizeof(*nlh);
	int len = nlh->nlmsg_len;
	const char *errstr = "(unknown)";

	if (ignore_errors)
		return NL_SKIP;

	if (!(nlh->nlmsg_flags & NLM_F_ACK_TLVS))
		return NL_STOP;

	if (!(nlh->nlmsg_flags & NLM_F_CAPPED))
		ack_len += err->msg.nlmsg_len - sizeof(*nlh);

	attrs = (void *) ((unsigned char *) nlh + ack_len);
	len -= ack_len;

	nla_parse(tb, NLMSGERR_ATTR_MAX, attrs, len, NULL);
	if (tb[NLMSGERR_ATTR_MSG])
		errstr = nla_data(tb[NLMSGERR_ATTR_MSG]);

	D("Netlink error(%d): %s\n", err->error, errstr);

	return NL_STOP;
}

struct nl_sock *
bridger_open_rtnl_socket(void)
{
	struct nl_sock *sock;
	int opt, fd;

	sock = nl_socket_alloc();
	if (!sock)
		return NULL;

	if (nl_connect(sock, NETLINK_ROUTE)) {
		nl_socket_free(sock);
		return NULL;
	}

	nl_socket_set_buffer_size(sock, 262144, 0);
	nl_cb_err(nl_socket_get_cb(sock), NL_CB_CUSTOM,
		  bridge_nl_error_cb, NULL);

	fd = nl_socket_get_fd(sock);
	opt = 1;
	setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &opt, sizeof(opt));

	opt = 1;
	setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &opt, sizeof(opt));

	return sock;
}

static bool bridger_has_flow_offload(void)
{
	struct utsname uts;
	char *sep;

	if (uname(&uts))
		return true;

	sep = strchr(uts.release, '.');
	if (!sep)
		return true;

	*sep = 0;
	if (atoi(uts.release) < 5)
		return false;

	return true;
}

#ifdef NL_UDEBUG
static void bridger_nl_udebug_cb(void *priv, struct nl_msg *msg)
{
    struct nlmsghdr *nlh = nlmsg_hdr(msg);

    udebug_netlink_msg(priv, nlmsg_get_proto(msg), nlh, nlh->nlmsg_len);
}
#endif

static void bridger_nl_resync(struct uloop_timeout *t)
{
	static struct ifinfomsg llmsg = { .ifi_family = AF_UNSPEC };
	static struct ndmsg ndmsg = { .ndm_family = PF_BRIDGE };
	static struct br_vlan_msg bvmsg = { .family = PF_BRIDGE };
	struct device *dev, *dtmp;
	struct fdb_entry *f, *ftmp;
	struct nl_msg *msg;

	avl_for_each_element(&devices, dev, node)
		dev->resync_seen = false;

	msg = nlmsg_alloc_simple(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP);
	nlmsg_append(msg, &llmsg, sizeof(llmsg), NLMSG_ALIGNTO);
	if (bridger_nl_resync_request(msg))
		goto retry;

	avl_for_each_element_safe(&devices, dev, node, dtmp)
		if (!dev->resync_seen)
			device_free(dev);

	if (bridger_refresh_linkinfo())
		goto retry;

	msg = nlmsg_alloc_simple(RTM_GETVLAN, NLM_F_REQUEST | NLM_F_DUMP);
	nlmsg_append(msg, &bvmsg, sizeof(bvmsg), NLMSG_ALIGNTO);
	nla_put_u32(msg, BRIDGE_VLANDB_DUMP_FLAGS, 0);
	if (bridger_nl_resync_request(msg))
		goto retry;

	avl_for_each_element(&devices, dev, node) {
		if (!dev->br)
			continue;

		avl_for_each_element(&dev->br->fdb, f, node)
			f->resync_seen = false;
	}

	msg = nlmsg_alloc_simple(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP);
	nlmsg_append(msg, &ndmsg, sizeof(ndmsg), NLMSG_ALIGNTO);
	if (bridger_nl_resync_request(msg))
		goto retry;

	avl_for_each_element(&devices, dev, node) {
		if (!dev->br)
			continue;

		avl_for_each_element_safe(&dev->br->fdb, f, node, ftmp)
			if (!f->resync_seen)
				fdb_delete(dev->br, f);
	}

	return;

retry:
	uloop_timeout_set(t, 1000);
}

int bridger_nl_init(void)
{
	has_flow_offload = bridger_has_flow_offload();

	cmd_sock = bridger_open_rtnl_socket();
	if (!cmd_sock)
		return -1;

	nl_socket_modify_cb(cmd_sock, NL_CB_VALID, NL_CB_CUSTOM,
			    bridger_nl_cmd_cb, NULL);

	event_sock = bridger_open_rtnl_socket();
	if (!event_sock)
		return -1;

	nl_socket_disable_seq_check(event_sock);
	nl_socket_modify_cb(event_sock, NL_CB_VALID, NL_CB_CUSTOM,
			    bridger_nl_event_cb, NULL);
	nl_cb_err(nl_socket_get_cb(event_sock), NL_CB_CUSTOM,
		  bridge_nl_error_cb, NULL);
	nl_socket_add_membership(event_sock, RTNLGRP_LINK);
	nl_socket_add_membership(event_sock, RTNLGRP_NEIGH);
	nl_socket_add_membership(event_sock, RTNLGRP_BRVLAN);

#ifdef NL_UDEBUG
	nl_socket_set_tx_debug_cb(cmd_sock, bridger_nl_udebug_cb, &udb_nl);
	nl_socket_set_rx_debug_cb(cmd_sock, bridger_nl_udebug_cb, &udb_nl);
	nl_socket_set_tx_debug_cb(event_sock, bridger_nl_udebug_cb, &udb_nl);
	nl_socket_set_rx_debug_cb(event_sock, bridger_nl_udebug_cb, &udb_nl);
#endif

	event_fd.fd = nl_socket_get_fd(event_sock);
	event_fd.cb = bridger_nl_sock_cb;
	uloop_fd_add(&event_fd, ULOOP_READ);

	resync_timer.cb = bridger_nl_resync;
	bridger_nl_resync(&resync_timer);

	return 0;
}
