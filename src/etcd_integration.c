#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <rte_cycles.h>

#include "etcd_integration.h"
#include "../northbound/controller/config_snapshot.h"
#include "fastrg.h"
#include "dbg.h"
#include "utils.h"
#include "../northbound/controller/etcd_client.h"
#include "../northbound/controller/kafka_producer.h"
#include "pppd/pppd.h"
#include "dhcpd/dhcpd.h"
#include "northbound.h"
#include "pdump_capture.h"

STATUS etcd_integration_init(FastRG_t *fastrg_ccb)
{
    if (!fastrg_ccb)
        return ERROR;

    etcd_status_t status = etcd_client_init(fastrg_ccb->etcd_endpoints, (void *)fastrg_ccb);
    if (status != ETCD_SUCCESS) {
        FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL, "Failed to initialize etcd client with endpoints: %s", fastrg_ccb->etcd_endpoints);
        return ERROR;
    }

    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL, "Etcd client initialized with endpoints: %s", fastrg_ccb->etcd_endpoints);
    return SUCCESS;
}

STATUS etcd_integration_start(FastRG_t *fastrg_ccb)
{
    if (fastrg_ccb == NULL || fastrg_ccb->node_uuid == NULL) {
        FastRG_LOG(ERR, fastrg_ccb->fp ? fastrg_ccb->fp : stdout, NULL, NULL, 
            "Invalid FastRG context or missing node UUID");
        return ERROR;
    }

    /* The node is read-only on etcd: config is owned by the controller. The
     * node only reads (watch); offline edits accumulate in the persisted local
     * snapshot (initialized in northbound() before this) and are reported to
     * the controller over Kafka on reconnect.
     *
     * The reason we call this function here is we need to compare configs in local snapshot and
     * etcd. If local snapshot has newer configs(dirty), we will send to controller over Kafka */
    if (kafka_report_offline_edits() == FALSE) {
        FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
            "Some offline config edits are still pending report; they remain queued");
    }

    // Load existing HSI configs from etcd before starting the watcher
    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL, "Loading existing HSI configs for node: %s", fastrg_ccb->node_uuid);
    /* Safe to apply straight from this lcore: fastrg_loop and the data-plane
     * lcores all wait on start_flag, which is set only after this returns. */
    etcd_status_t load_status = etcd_client_load_existing_configs(
        fastrg_ccb->node_uuid,
        hsi_config_changed_callback,
        user_count_changed_callback,
        dns_record_changed_callback, // static DNS records are applied here, like the HSI configs
        fastrg_ccb);

    if (load_status != ETCD_SUCCESS) {
        /* etcd unreachable at boot: operate from the persisted snapshot as the
         * base — apply its subscriber count, HSI configs and static DNS
         * records through the same callbacks the etcd load would have used.
         * The watcher below still recovers live sync once etcd returns. */
        FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
            "Failed to load configs from etcd; operating from the local snapshot");
        config_snapshot_apply_all(fastrg_ccb->node_uuid,
            hsi_config_changed_callback, user_count_changed_callback,
            dns_record_changed_callback, fastrg_ccb);
    }

    // Start etcd watching. Watch/reconcile events are delivered to fastrg_loop
    // via FastRG_t.cp_q; only sync_request_callback is passed through.
    etcd_status_t status = etcd_client_start_watch(
        fastrg_ccb->node_uuid, sync_request_callback);

    if (status != ETCD_SUCCESS) {
        FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL, "Failed to start etcd watching for node: %s", fastrg_ccb->node_uuid);
        return ERROR;
    }

    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL, "Etcd integration started for node: %s", fastrg_ccb->node_uuid);
    return SUCCESS;
}

void etcd_integration_stop(FastRG_t *fastrg_ccb)
{
    if (!fastrg_ccb)
        return;

    // Stop etcd watching
    etcd_client_stop_watch();

    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL, "Etcd integration stopped");
}

void etcd_integration_cleanup(FastRG_t *fastrg_ccb)
{
    etcd_integration_stop(fastrg_ccb);
    etcd_client_cleanup();

    if (fastrg_ccb)
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL, "Etcd integration cleaned up");
}

int parse_user_id(const char *user_id_str, int max_count)
{
    if (!user_id_str || max_count <= 0 || user_id_str[0] < '1' || user_id_str[0] > '9')
        return -1;

    size_t len = strspn(user_id_str, "0123456789");
    if (user_id_str[len] != '\0' || len > 10)
        return -1;

    /* Ten digits at most, so the value cannot overflow 64 bits. */
    unsigned long long val = strtoull(user_id_str, NULL, 10);
    if (val > (unsigned long long)max_count)
        return -1;

    return (int)val - 1;
}

BOOL hsi_config_matches_local(const char *user_id,
    const hsi_config_t *etcd_config, void *user_data)
{
    FastRG_t *fastrg_ccb = (FastRG_t *)user_data;
    if (!fastrg_ccb || !user_id || !etcd_config)
        return FALSE;

    int ccb_id = parse_user_id(user_id, fastrg_ccb->user_count);
    if (ccb_id < 0 || !is_valid_ccb_id(fastrg_ccb, ccb_id))
        return FALSE;

    ppp_ccb_t *ppp_ccb = PPPD_GET_CCB(fastrg_ccb, ccb_id);
    dhcp_ccb_t *dhcp_ccb = DHCPD_GET_CCB(fastrg_ccb, ccb_id);
    if (!ppp_ccb || !dhcp_ccb)
        return FALSE;

    U16 etcd_vlan;
    if (parse_vlan_id(etcd_config->vlan_id, &etcd_vlan) == ERROR) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: bad etcd vlan_id=\"%s\"", user_id, etcd_config->vlan_id);
        return FALSE;
    }
    U16 local_vlan = (U16)rte_atomic16_read(&ppp_ccb->vlan_id);
    if (local_vlan != etcd_vlan) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: VLAN mismatch local=%u etcd=%u", user_id, local_vlan, etcd_vlan);
        return FALSE;
    }

    /* Credential read side: compare under cred_lock (a config update on the
     * gRPC thread may free+realloc the buffers concurrently). Logging is not
     * allowed inside the critical section, so only the compare results are
     * computed under the lock. */
    rte_spinlock_lock(&ppp_ccb->cred_lock);
    BOOL acc_match = (ppp_ccb->ppp_user_acc != NULL &&
        strcmp((const char *)ppp_ccb->ppp_user_acc, etcd_config->account_name) == 0);
    BOOL pwd_match = (ppp_ccb->ppp_passwd != NULL &&
        strcmp((const char *)ppp_ccb->ppp_passwd, etcd_config->password) == 0);
    rte_spinlock_unlock(&ppp_ccb->cred_lock);
    if (!acc_match) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: account mismatch etcd=\"%s\"",
            user_id, etcd_config->account_name);
        return FALSE;
    }
    if (!pwd_match) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: password mismatch", user_id);
        return FALSE;
    }

    U32 etcd_gw, etcd_subnet, etcd_ip_start, etcd_ip_end;
    if (parse_ip(etcd_config->dhcp_gateway, &etcd_gw) == ERROR ||
            parse_ip(etcd_config->dhcp_subnet, &etcd_subnet) == ERROR ||
            parse_ip_range(etcd_config->dhcp_addr_pool, &etcd_ip_start, &etcd_ip_end) == ERROR) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: failed to parse etcd dhcp fields", user_id);
        return FALSE;
    }
    if (dhcp_ccb->dhcp_server_ip != etcd_gw) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: gateway mismatch local=0x%08x etcd=0x%08x",
            user_id, dhcp_ccb->dhcp_server_ip, etcd_gw);
        return FALSE;
    }
    if (dhcp_ccb->subnet_mask != etcd_subnet) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: subnet mismatch local=0x%08x etcd=0x%08x",
            user_id, dhcp_ccb->subnet_mask, etcd_subnet);
        return FALSE;
    }

    U32 expected_pool_len = rte_be_to_cpu_32(etcd_ip_end) >= rte_be_to_cpu_32(etcd_ip_start) ?
        rte_be_to_cpu_32(etcd_ip_end) - rte_be_to_cpu_32(etcd_ip_start) + 1 :
        rte_be_to_cpu_32(etcd_ip_start) - rte_be_to_cpu_32(etcd_ip_end) + 1;
    if (dhcp_ccb->per_lan_user_pool_len != expected_pool_len) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: pool_len mismatch local=%u etcd=%u",
            user_id, dhcp_ccb->per_lan_user_pool_len, expected_pool_len);
        return FALSE;
    }
    if (expected_pool_len > 0 && dhcp_ccb->per_lan_user_pool &&
        dhcp_ccb->per_lan_user_pool[0] &&
        dhcp_ccb->per_lan_user_pool[0]->ip_pool.ip_addr != etcd_ip_start) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: pool_start mismatch local=0x%08x etcd=0x%08x",
            user_id, dhcp_ccb->per_lan_user_pool[0]->ip_pool.ip_addr, etcd_ip_start);
        return FALSE;
    }

    BOOL local_dns_proxy_enable = dhcp_ccb->dns_state.dns_proxy_enabled;
    BOOL etcd_dns_proxy_enable = etcd_config->dns_proxy_enable;
    if (local_dns_proxy_enable != etcd_dns_proxy_enable) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: dns_proxy_enable mismatch local=%s etcd=%s",
            user_id, local_dns_proxy_enable ? "true" : "false",
            etcd_dns_proxy_enable ? "true" : "false");
        return FALSE;
    }

    BOOL local_tcp_conntrack_enable = ppp_ccb->tcp_conntrack_enabled;
    BOOL etcd_tcp_conntrack_enable = etcd_config->tcp_conntrack_enable;
    if (local_tcp_conntrack_enable != etcd_tcp_conntrack_enable) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: tcp_conntrack_enable mismatch local=%s etcd=%s",
            user_id, local_tcp_conntrack_enable ? "true" : "false",
            etcd_tcp_conntrack_enable ? "true" : "false");
        return FALSE;
    }

    BOOL local_ipv6_enable = ppp_ccb->ipv6_enabled;
    BOOL etcd_ipv6_enable = etcd_config->ipv6_enable;
    if (local_ipv6_enable != etcd_ipv6_enable) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: ipv6_enable mismatch local=%s etcd=%s",
            user_id, local_ipv6_enable ? "true" : "false",
            etcd_ipv6_enable ? "true" : "false");
        return FALSE;
    }

    int local_active = 0;
    for(int i=0; i<PORT_FWD_TABLE_SIZE; i++) {
        if (rte_atomic16_read(&ppp_ccb->port_fwd_table[i].is_active) == 1)
            local_active++;
    }
    if (local_active != etcd_config->port_mapping_count) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Sync match[%s]: port_mapping count mismatch local=%d etcd=%d",
            user_id, local_active, etcd_config->port_mapping_count);
        return FALSE;
    }
    for(int i=0; i<etcd_config->port_mapping_count; i++) {
        const port_mapping_t *pm = &etcd_config->port_mappings[i];
        if (pm->eport >= PORT_FWD_TABLE_SIZE)
            return FALSE;
        const port_fwd_entry_t *e = &ppp_ccb->port_fwd_table[pm->eport];
        if (rte_atomic16_read((rte_atomic16_t *)&e->is_active) != 1) {
            FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                "Sync match[%s]: port_fwd[%u] inactive in local", user_id, pm->eport);
            return FALSE;
        }
        /* Pairs with port_fwd_add() before comparing the published fields. */
        rte_atomic_thread_fence(rte_memory_order_acquire);
        if (rte_be_to_cpu_16(e->iport) != pm->dport) {
            FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                "Sync match[%s]: port_fwd[%u] iport mismatch local=%u etcd=%u",
                user_id, pm->eport, rte_be_to_cpu_16(e->iport), pm->dport);
            return FALSE;
        }
        U32 etcd_dip;
        if (parse_ip(pm->dip, &etcd_dip) == ERROR || e->dip != etcd_dip) {
            FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                "Sync match[%s]: port_fwd[%u] dip mismatch local=0x%08x etcd=\"%s\"",
                user_id, pm->eport, e->dip, pm->dip);
            return FALSE;
        }
    }

    return TRUE;
}

/* Minimum spacing between PPPoE dials, to avoid a PADI storm when a node
 * restart loads many desire_status=connect subscribers at once (slice 13). */
#define PPPOE_DIAL_MIN_GAP_US 50000   /* 50 ms */

void reconcile_pppoe_desire(FastRG_t *fastrg_ccb, int ccb_id, const char *desire_status)
{
    static uint64_t s_last_dial_cycles = 0;   /* control-plane thread only */

    ppp_ccb_t *ppp_ccb = PPPD_GET_CCB(fastrg_ccb, ccb_id);
    if (ppp_ccb == NULL)
        return;

    BOOL want_connect = (desire_status != NULL &&
        strcmp(desire_status, DESIRE_STATUS_CONNECT) == 0);
    BOOL is_connected = (rte_atomic16_read(&ppp_ccb->ppp_bool) == 1);

    if (want_connect && !is_connected) {
        /* Stagger consecutive dials: enforce a minimum gap since the last one.
         * Only consecutive dials (bulk restart/reconcile) ever wait; an isolated
         * dial proceeds immediately. */
        uint64_t hz = rte_get_tsc_hz();
        if (hz > 0 && s_last_dial_cycles != 0) {
            uint64_t min_gap = (hz / 1000000ULL) * PPPOE_DIAL_MIN_GAP_US;
            uint64_t elapsed = rte_get_tsc_cycles() - s_last_dial_cycles;
            if (elapsed < min_gap)
                rte_delay_us_block((min_gap - elapsed) / (hz / 1000000ULL));
        }
        s_last_dial_cycles = rte_get_tsc_cycles();
        rte_atomic16_set(&ppp_ccb->redial_pending, 0);  /* dialing now, no deferral needed */
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "desire_status=connect for user %d, dialing PPPoE", ccb_id + 1);
        execute_pppoe_dial(fastrg_ccb, ccb_id);
    } else if (!want_connect && is_connected) {
        rte_atomic16_set(&ppp_ccb->redial_pending, 0);  /* we want it down */
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "desire_status=disconnect for user %d, hanging up PPPoE", ccb_id + 1);
        execute_pppoe_hangup(fastrg_ccb, ccb_id);
    } else if (want_connect && is_connected && ppp_ccb->ppp_processing == TRUE) {
        /* Desire is connect but the session is still tearing down from an earlier
         * hangup (ppp_bool stays 1, and ppp_processing==TRUE, until END_PHASE).
         * execute_pppoe_dial would no-op here because ppp_bool==1, so the connect
         * would be silently dropped and only recovered by the next 60s reconcile
         * sweep. Instead, remember the intent: exit_ppp re-dials the moment the
         * teardown completes. (Loop-safe: ppp_processing is TRUE only while
         * disconnecting, so a failing dial-up never sets this.) */
        rte_atomic16_set(&ppp_ccb->redial_pending, 1);
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "desire_status=connect for user %d during teardown; will redial after it completes",
            ccb_id + 1);
    } else {
        /* Stable connected (and desired) or stable down (and not desired): nothing
         * to do, and no deferred redial should linger. */
        rte_atomic16_set(&ppp_ccb->redial_pending, 0);
    }
}

static S64 hsi_get_subscriber_last_revision(const FastRG_t *fastrg_ccb, int ccb_id)
{
    if (fastrg_ccb->hsi_subscriber_last_revision == NULL || ccb_id < 0 ||
            ccb_id >= (int)fastrg_ccb->max_user_count)
        return 0;
    return fastrg_ccb->hsi_subscriber_last_revision[ccb_id];
}

static void hsi_set_subscriber_last_revision(FastRG_t *fastrg_ccb, int ccb_id, S64 revision)
{
    if (fastrg_ccb->hsi_subscriber_last_revision == NULL || ccb_id < 0 ||
            ccb_id >= (int)fastrg_ccb->max_user_count)
        return;
    fastrg_ccb->hsi_subscriber_last_revision[ccb_id] = revision;
}

static S64 etcd_get_dns_subscriber_last_revision(const FastRG_t *fastrg_ccb, int ccb_id)
{
    if (fastrg_ccb->dns_subscriber_last_revision == NULL || ccb_id < 0 ||
            ccb_id >= (int)fastrg_ccb->max_user_count)
        return 0;
    return fastrg_ccb->dns_subscriber_last_revision[ccb_id];
}

static void etcd_set_dns_subscriber_last_revision(FastRG_t *fastrg_ccb, int ccb_id, S64 revision)
{
    if (fastrg_ccb->dns_subscriber_last_revision == NULL || ccb_id < 0 ||
            ccb_id >= (int)fastrg_ccb->max_user_count)
        return;
    fastrg_ccb->dns_subscriber_last_revision[ccb_id] = revision;
}

BOOL is_hsi_etcd_revision_newest(S64 subscriber_last_revision, const etcd_event_t *ev)
{
    if (ev == NULL)
        return FALSE;
    /* Live watch events are always the newest keys */
    if (ev->from_reconcile == FALSE)
        return TRUE;
    return (ev->revision < subscriber_last_revision) ? FALSE : TRUE;
}

BOOL is_sweep_may_remove(S64 subscriber_last_revision, S64 reconcile_revision)
{
    /* subscriber_last_revision = 0 means it is not from etcd(e.g. CLI config). 
    * reconcile_revision = 0 means sweep(reconcile deletion) does not have a 
    * revision(e.g. legacy event). Both scenarios mean the subscriber config 
    * is removable. */
    if (subscriber_last_revision == 0 || reconcile_revision == 0)
        return TRUE;
    return (subscriber_last_revision <= reconcile_revision) ? TRUE : FALSE;
}

STATUS hsi_config_changed_callback(const char *node_id, const char *user_id,
    const hsi_config_t *config, etcd_action_type_t action,
    int64_t revision, void *user_data)
{
    FastRG_t *fastrg_ccb = (FastRG_t *)user_data;
    STATUS ret = SUCCESS;
    BOOL is_update = TRUE;

    if (!fastrg_ccb || !node_id || !user_id)
        return ERROR;

    int ccb_id = parse_user_id(user_id, fastrg_ccb->user_count);
    if (ccb_id < 0) {
        FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL, "Invalid user_id: %s (valid range: 1~%d)", 
            user_id, fastrg_ccb->user_count);
        return ERROR;
    }

    /* Self-event filtering already happened on the watcher thread before this
     * event was enqueued (see process_hsi_event), so no etcd_is_self_event()
     * check is needed here. */
    switch (action) {
        /* CREATE action is treated as an update with is_update = FALSE */
        case HSI_ACTION_CREATE:
            is_update = FALSE;
            /* fallthrough */
        case HSI_ACTION_UPDATE:
            if (!config) {
                FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL, "Null config for HSI user %s", user_id);
                return ERROR;
            }

            FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL, 
                "HSI config %s for user %s (revision %" PRId64 "): VLAN=%s, Account=%s, DHCP_Pool=%s", 
                (action == HSI_ACTION_CREATE) ? "created" : "updated",
                user_id, revision, config->vlan_id, config->account_name, config->dhcp_addr_pool);

            // Apply HSI configuration
            ret = apply_hsi_config(fastrg_ccb, ccb_id, config, is_update);
            // The node no longer writes to etcd to "fix" a failed apply; etcd is
            // owned by the CLI/controller. The failure is reported to the controller
            // via Kafka (slice 11); here we just log. apply_hsi_config cleans up its
            // own local state on failure.
            if (ret == ERROR) {
                FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL,
                    "Failed to apply HSI config for user %s (will be reported via Kafka)", user_id);
            } else {
                // HSI config applied successfully, now reconcile port-mapping rules
                if (config->port_mapping_count > 0 || action == HSI_ACTION_UPDATE) {
                    STATUS pm_ret = reconcile_port_mapping(fastrg_ccb, ccb_id,
                        config->port_mappings, config->port_mapping_count);
                    if (pm_ret == ERROR) {
                        FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL,
                            "Port-mapping reconciliation failed for user %s", user_id);
                        ret = ERROR; // Signal failure so caller writes fallback error
                    }
                }

                /* Reconcile the live PPPoE session toward the desired state.
                 * desire_status is the single source of truth for PPPoE intent
                 * (set only by CLI/controller). This runs for live updates,
                 * periodic reconcile, and startup load alike, so the node
                 * re-establishes/tears down sessions from desire_status alone.
                 * execute_pppoe_dial/hangup are idempotent (skip when already
                 * in the target state). */
                reconcile_pppoe_desire(fastrg_ccb, ccb_id, config->desire_status);
                hsi_set_subscriber_last_revision(fastrg_ccb, ccb_id, revision);
            }
            break;

        case HSI_ACTION_DELETE:
            FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL, 
                "HSI config deleted for user %s (revision %ld)", user_id, revision);

            // Remove HSI configuration
            ret = remove_hsi_config(fastrg_ccb, ccb_id);
            /* Keep the delete's revision so in case older etcd event arrives
            won't override the delete */
            if (ret == SUCCESS)
                hsi_set_subscriber_last_revision(fastrg_ccb, ccb_id, revision);
            break;

        default:
            FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL, "Unknown HSI action type: %d", action);
            ret = ERROR;
            break;
    }

    return ret;
}

STATUS etcd_integration_republish_config_status(FastRG_t *fastrg_ccb, U32 *out_event_count)
{
    U32 count = 0;

    if (fastrg_ccb == NULL || out_event_count == NULL)
        return ERROR;
    if (fastrg_ccb->is_standalone == TRUE || etcd_client_is_connected() == 0)
        return ERROR;

    for(U16 ccb_id=0; ccb_id<fastrg_ccb->user_count; ccb_id++) {
        char              user_id[16];
        hsi_config_full_t full;
        etcd_status_t     st;
        etcd_event_t     *ev;

        snprintf(user_id, sizeof(user_id), "%d", ccb_id + 1);

        memset(&full, 0, sizeof(full));
        st = etcd_client_get_hsi_config(fastrg_ccb->node_uuid, user_id, &full);
        if (st != ETCD_SUCCESS)
            continue;   /* unconfigured, or a transient read the caller retries */

        ev = fastrg_alloc_etcd_event(ETCD_EVENT_HSI);
        if (ev == NULL) {
            hsi_config_free_port_mappings(&full.config);
            continue;
        }
        ev->action         = HSI_ACTION_UPDATE;
        ev->revision       = full.mod_revision;
        ev->from_reconcile = FALSE;
        ev->from_republish = TRUE;
        strncpy(ev->node_id, fastrg_ccb->node_uuid, sizeof(ev->node_id) - 1);
        strncpy(ev->user_id, user_id, sizeof(ev->user_id) - 1);
        /* Hands the port_mappings allocation to the event; the loop frees it. */
        ev->event_data.hsi.config         = full.config;
        ev->event_data.hsi.desire_connect =
            (strcmp(full.config.desire_status, "connect") == 0) ? TRUE : FALSE;
        /* The event carries a shorter field than the etcd read does, so the
         * precision bounds the copy and leaves it NUL-terminated. */
        snprintf(ev->event_data.hsi.resource_version,
            sizeof(ev->event_data.hsi.resource_version), "%.*s",
            (int)(sizeof(ev->event_data.hsi.resource_version) - 1),
            full.resource_version);

        if (fastrg_gen_etcd_event(fastrg_ccb, ev) != SUCCESS) {
            /* Dropping one is safe: the controller's confirmation loop asks
             * again when the row it is waiting for does not arrive. */
            FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
                "Config status republish: control queue full, skipping user %s", user_id);
            etcd_event_free(ev);
            continue;
        }
        count++;
    }

    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
        "Config status republish queued %u subscriber(s) for re-check", count);
    *out_event_count = count;
    return SUCCESS;
}

STATUS user_count_changed_callback(const char *node_id, 
    const user_count_config_t *config, etcd_action_type_t action,
    int64_t revision, void *user_data)
{
    FastRG_t *fastrg_ccb = (FastRG_t *)user_data;
    STATUS ret = SUCCESS;

    if (!fastrg_ccb || !node_id || !config)
        return ERROR;

    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
        "User count change request received (revision %" PRId64 "): action=%d, new_count=%d, current_count=%d",
        revision, action, config->user_count, fastrg_ccb->user_count);

    switch (action) {
        case HSI_ACTION_CREATE:
        case HSI_ACTION_UPDATE: {
            int new_count = config->user_count;
            int current_count = fastrg_ccb->user_count;

            if (new_count <= 0) {
                FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL,
                    "Invalid user count: %d", new_count);
                return ERROR;
            }

            /* Local capacity guard: the node computes its memory capacity at
             * startup, so it must refuse a count beyond that limit no
             * matter who asked. The node is read-only on etcd: the desired
             * count stays there and the refusal is reported via Kafka, making
             * the drift visible instead of silently exhausting the mempool. */
            if (new_count > fastrg_ccb->max_user_count) {
                FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL,
                    "Requested user count %d exceeds node capacity %u; rejecting",
                    new_count, fastrg_ccb->max_user_count);
                kafka_report_runtime_error("user_count", "COUNT_EXCEEDS_MAX",
                    "requested subscriber count exceeds node capacity", NULL);
                return ERROR;
            }

            if (new_count == current_count) {
                FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                    "User count unchanged: %d", current_count);
                return SUCCESS;
            }

            if (new_count > current_count) {
                /* Fixed-max prealloc: every CCB slot and stats row up to
                 * max_user_count already exists (allocated at init), so
                 * growing the subscriber count is purely exposing more
                 * slots. Each ccb will be initialized when the dedicated config 
                 * is received. */
                fastrg_ccb->user_count = new_count;
                FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                    "Subscriber count raised %d -> %d (slots preallocated up to max %u)",
                    current_count, new_count, fastrg_ccb->max_user_count);
            } else {
                // Need to remove CCBs
                U16 to_remove = (U16)(current_count - new_count);
                FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                    "Removing %u CCBs (current: %d, target: %d)", to_remove, current_count, new_count);
                fastrg_ccb->user_count = new_count;
                /* we don't need to remove CCBs explicitly because the ccbs maybe reused in the future */
                pppd_disable_ccb(fastrg_ccb, to_remove, current_count);
                dhcpd_disable_ccb(fastrg_ccb, to_remove, current_count);
                fastrg_disable_subscriber_stats(fastrg_ccb, to_remove, current_count);
                fastrg_disable_pppoes_stats(fastrg_ccb, to_remove, current_count);
                fastrg_pdump_disable_ccb(fastrg_ccb, to_remove, current_count);
                FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                    "Successfully removed %u CCBs, new user_count: %d", to_remove, fastrg_ccb->user_count);
            }
            break;
        }

        case HSI_ACTION_DELETE:
            FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                "User count config deleted (revision %" PRId64 ")", revision);
            // Deletion means we should keep the current user_count
            ret = SUCCESS;
            break;

        default:
            FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
                "Unknown user count action type: %d", action);
            ret = ERROR;
            break;
    }

    return ret;
}

// Callback to handle sync request from etcd_client after reconnection
// This writes local state to etcd if etcd doesn't have the data
void sync_request_callback(const char *node_id, void *user_data)
{
    FastRG_t *fastrg_ccb = (FastRG_t *)user_data;

    if (!fastrg_ccb || !node_id) {
        return;
    }

    /* etcd has no data for this node after (re)connection. The node is read-only
     * on etcd now: config and subscriber count are owned by the CLI/controller,
     * so the node does NOT seed them back. Local-vs-etcd reconciliation is handled
     * by the watch/reconcile path; CLI-originated offline writes are flushed from
     * the local queue (slice 10). */
    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
        "etcd (re)connected with no data for node %s; node is read-only on etcd, "
        "not seeding config back", node_id);
}

STATUS dns_record_changed_callback(const char *node_id, const char *user_id,
    const dns_record_config_t *record, etcd_action_type_t action,
    int64_t revision, void *user_data)
{
    FastRG_t *fastrg_ccb = (FastRG_t *)user_data;
    if (!fastrg_ccb || !user_id || !record) {
        return ERROR;
    }

    int ccb_id = parse_user_id(user_id, fastrg_ccb->user_count);
    if (!is_valid_ccb_id(fastrg_ccb, ccb_id)) {
        FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
            "DNS record callback: invalid ccb_id %d for user %s", ccb_id, user_id);
        return ERROR;
    }

    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
        "DNS record event: user=%s domain=%s action=%d rev=%ld",
        user_id, record->domain, action, (long)revision);

    switch (action) {
        case HSI_ACTION_CREATE:
        case HSI_ACTION_UPDATE:
            return apply_dns_record(fastrg_ccb, ccb_id, record);
        case HSI_ACTION_DELETE:
            return remove_dns_record(fastrg_ccb, ccb_id, record->domain);
        default:
            FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
                "DNS record callback: unknown action %d", action);
            return ERROR;
    }
}

/* Reconcile sweep: remove subscribers active locally but no longer present in
 * etcd. Runs on the control-plane loop, so reading CCB state here is race-free. */
static void etcd_reconcile_sweep(FastRG_t *fastrg_ccb, const int *present, int count,
    S64 reconcile_revision)
{
    for(int ccb_id=0; ccb_id<fastrg_ccb->user_count; ccb_id++) {
        ppp_ccb_t *ppp_ccb = PPPD_GET_CCB(fastrg_ccb, ccb_id);
        if (ppp_ccb == NULL || rte_atomic16_read(&ppp_ccb->vlan_id) == 0)
            continue;   /* not active locally */

        BOOL in_etcd = FALSE;
        for(int i=0; i<count; i++) {
            if (present[i] == ccb_id) {
                in_etcd = TRUE;
                break;
            }
        }
        if (in_etcd == TRUE)
            continue;
        if (is_sweep_may_remove(hsi_get_subscriber_last_revision(fastrg_ccb, ccb_id),
                reconcile_revision) == FALSE)
            continue;
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Reconcile sweep: user %d active locally but absent from etcd, removing",
            ccb_id + 1);
        if (remove_hsi_config(fastrg_ccb, ccb_id) == SUCCESS) {
            /* Record the revision of the delete event so it doesn't get overridden
            if there is an older event comes. */
            hsi_set_subscriber_last_revision(fastrg_ccb, ccb_id, reconcile_revision);
        }
    }
}

int etcd_build_present_ccb_ids(const FastRG_t *fastrg_ccb, const char *const *user_ids,
    int user_id_count, int *present_out)
{
    int count = 0;

    if (fastrg_ccb == NULL || user_ids == NULL || present_out == NULL)
        return 0;

    for(int i=0; i<user_id_count; i++) {
        /* Not user_count: the list is every id in etcd; the sweep applies the count. */
        int ccb_id = parse_user_id(user_ids[i], fastrg_ccb->max_user_count);
        if (ccb_id >= 0)
            present_out[count++] = ccb_id;
    }
    return count;
}

void etcd_plan_dns_reconcile(const char *const *user_ids, const BOOL *parsed, int key_count,
    int user_count, etcd_dns_key_action_t *key_actions, BOOL *clear)
{
    if (key_count > 0 && (user_ids == NULL || parsed == NULL || key_actions == NULL))
        return;
    if (user_count > 0 && clear == NULL)
        return;

    for(int ccb_id=0; ccb_id<user_count; ccb_id++)
        clear[ccb_id] = TRUE;

    for(int i=0; i<key_count; i++) {
        int ccb_id = parse_user_id(user_ids[i], user_count);
        if (ccb_id < 0) {
            key_actions[i] = ETCD_DNS_KEY_SKIP;
            continue;
        }
        /* A user with a key is never cleared, even when its value is unreadable. */
        clear[ccb_id] = FALSE;
        key_actions[i] = (parsed[i] == TRUE) ? ETCD_DNS_KEY_SET : ETCD_DNS_KEY_KEEP;
    }
}

/* Apply one user's DNS record set; returns SUCCESS only when it took effect. */
static STATUS etcd_apply_dns_set(FastRG_t *fastrg_ccb, int ccb_id,
    const dns_record_config_t *records, int count, S64 revision, BOOL from_reconcile)
{
    S64 last_revision = etcd_get_dns_subscriber_last_revision(fastrg_ccb, ccb_id);

    /* Live events always apply; a reconcile older than the applied set is stale. */
    if (from_reconcile == TRUE && revision < last_revision) {
        FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
            "Reconcile: DNS user %d revision %" PRId64 " is older than the applied "
            "%" PRId64 ", skipping stale reconcile", ccb_id + 1, revision, last_revision);
        return ERROR;
    }
    if (apply_dns_record_set(fastrg_ccb, ccb_id, records, count) != SUCCESS)
        return ERROR;
    etcd_set_dns_subscriber_last_revision(fastrg_ccb, ccb_id, revision);
    return SUCCESS;
}

/* Make each user's DNS records match etcd; runs on the control-plane loop. */
static void etcd_reconcile_dns_sweep(FastRG_t *fastrg_ccb, const etcd_dns_sweep_key_t *keys,
    int key_count, S64 reconcile_revision)
{
    int user_count = fastrg_ccb->user_count;
    const char **user_ids = NULL;
    BOOL *parsed = NULL;
    etcd_dns_key_action_t *actions = NULL;
    BOOL *clear = NULL;
    int applied = 0, cleared = 0;

    if (key_count > 0) {
        user_ids = fastrg_calloc(const char *, key_count, sizeof(*user_ids), 0);
        parsed = fastrg_calloc(BOOL, key_count, sizeof(*parsed), 0);
        actions = fastrg_calloc(etcd_dns_key_action_t, key_count, sizeof(*actions), 0);
    }
    if (user_count > 0)
        clear = fastrg_calloc(BOOL, user_count, sizeof(*clear), 0);
    if ((key_count > 0 && (keys == NULL || user_ids == NULL || parsed == NULL || actions == NULL)) ||
            (user_count > 0 && clear == NULL)) {
        FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL,
            "Reconcile: DNS sweep of %d key(s) skipped, out of memory", key_count);
        goto out;
    }

    for(int i=0; i<key_count; i++) {
        user_ids[i] = keys[i].user_id;
        parsed[i] = keys[i].parsed;
    }
    etcd_plan_dns_reconcile(user_ids, parsed, key_count, user_count, actions, clear);

    for(int i=0; i<key_count; i++) {
        if (actions[i] == ETCD_DNS_KEY_KEEP) {
            FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                "Reconcile: DNS user %s value unreadable, keeping the current records",
                keys[i].user_id);
            continue;
        }
        if (actions[i] != ETCD_DNS_KEY_SET)
            continue;
        if (etcd_apply_dns_set(fastrg_ccb, parse_user_id(keys[i].user_id, user_count),
                keys[i].records, keys[i].count, keys[i].revision, TRUE) == SUCCESS)
            applied++;
    }

    for(int ccb_id=0; ccb_id<user_count; ccb_id++) {
        if (clear[ccb_id] == FALSE)
            continue;
        if (etcd_apply_dns_set(fastrg_ccb, ccb_id, NULL, 0, reconcile_revision, TRUE) == SUCCESS)
            cleared++;
    }

    FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
        "Reconcile: DNS sweep applied %d key(s), cleared %d", applied, cleared);

out:
    fastrg_mfree(user_ids);
    fastrg_mfree(parsed);
    fastrg_mfree(actions);
    fastrg_mfree(clear);
}

BOOL etcd_is_reconcile_hsi_outside_count(const FastRG_t *fastrg_ccb, const etcd_event_t *ev)
{
    if (fastrg_ccb == NULL || ev == NULL || ev->from_reconcile == FALSE)
        return FALSE;
    return (parse_user_id(ev->user_id, fastrg_ccb->user_count) < 0) ? TRUE : FALSE;
}

void etcd_event_dispatch(FastRG_t *fastrg_ccb, etcd_event_t *ev)
{
    if (fastrg_ccb == NULL || ev == NULL)
        return;

    switch (ev->kind) {
        case ETCD_EVENT_HSI: {
            const hsi_config_t *cfg =
                (ev->action == HSI_ACTION_DELETE) ? NULL : &ev->event_data.hsi.config;
            int gate_ccb_id = parse_user_id(ev->user_id, fastrg_ccb->user_count);

            /* An etcd key beyond the count is reported by live events, not every reconcile. */
            if (etcd_is_reconcile_hsi_outside_count(fastrg_ccb, ev) == TRUE) {
                FastRG_LOG(DBG, fastrg_ccb->fp, NULL, NULL,
                    "Reconcile: HSI user %s is outside the subscriber count %u, skipping",
                    ev->user_id, fastrg_ccb->user_count);
                break;
            }

            /* Sometimes reconcile events may arrive in delay. We must check if the event is 
             * still relevant. */
            if (is_hsi_etcd_revision_newest(hsi_get_subscriber_last_revision(fastrg_ccb, gate_ccb_id),
                    ev) == FALSE) {
                FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                    "Reconcile: HSI user %s revision %" PRId64 " is older than the applied "
                    "%" PRId64 ", skipping stale reconcile", ev->user_id, ev->revision,
                    hsi_get_subscriber_last_revision(fastrg_ccb, gate_ccb_id));
                break;
            }

            /* A republish whose state already matches is confirmed as-is, so
             * the consumer refreshes its view without recording a transition
             * that never happened. */
            if (ev->from_republish && cfg != NULL &&
                    hsi_config_matches_local(ev->user_id, cfg, fastrg_ccb)) {
                kafka_report_config_apply_result(ev->user_id, "update", TRUE, NULL, NULL,
                    ev->event_data.hsi.resource_version, TRUE, ev->revision);
                break;
            }

            /* Reconcile events skip re-applying configs whose local state already
             * matches, but still reconcile the PPPoE session toward desire_status
             * so a dropped session is re-dialed (or a stale one torn down). */
            if (ev->from_reconcile && cfg != NULL &&
                    hsi_config_matches_local(ev->user_id, cfg, fastrg_ccb)) {
                FastRG_LOG(INFO, fastrg_ccb->fp, NULL, NULL,
                    "Reconcile: HSI user %s already matches local state, reconciling PPPoE only",
                    ev->user_id);
                int rc_ccb_id = parse_user_id(ev->user_id, fastrg_ccb->user_count);
                if (rc_ccb_id >= 0)
                    reconcile_pppoe_desire(fastrg_ccb, rc_ccb_id, cfg->desire_status);
                break;
            }

            STATUS ret = hsi_config_changed_callback(ev->node_id, ev->user_id, cfg,
                ev->action, ev->revision, fastrg_ccb);

            /* Reaching here means the config was really applied: matching
             * reconciles returned above, so this reports state changes only. */
            const char *action_str = (ev->action == HSI_ACTION_CREATE) ? "create"
                                   : (ev->action == HSI_ACTION_DELETE) ? "delete" : "update";
            if (ret == SUCCESS) {
                kafka_report_config_apply_result(ev->user_id, action_str, TRUE, NULL, NULL,
                    ev->event_data.hsi.resource_version, FALSE, ev->revision);
            } else {
                FastRG_LOG(ERR, fastrg_ccb->fp, NULL, NULL,
                    "HSI %s apply failed for user %s (reported via Kafka)", action_str, ev->user_id);
                kafka_report_config_apply_result(ev->user_id, action_str, FALSE,
                    "apply_failed", "node failed to apply HSI config",
                    ev->event_data.hsi.resource_version, FALSE, ev->revision);
            }
            break;
        }

        case ETCD_EVENT_USER_COUNT:
            user_count_changed_callback(ev->node_id, &ev->event_data.user_count,
                ev->action, ev->revision, fastrg_ccb);
            break;

        case ETCD_EVENT_DNS_SET: {
            int dns_ccb_id = parse_user_id(ev->user_id, fastrg_ccb->user_count);

            if (dns_ccb_id < 0) {
                FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
                    "DNS record set: invalid user %s", ev->user_id);
                break;
            }
            etcd_apply_dns_set(fastrg_ccb, dns_ccb_id, ev->event_data.dns_set.records,
                ev->event_data.dns_set.count, ev->revision, ev->from_reconcile);
            break;
        }

        case ETCD_EVENT_HSI_SWEEP:
            etcd_reconcile_sweep(fastrg_ccb, ev->event_data.sweep.present_ccb_ids,
                ev->event_data.sweep.count, ev->event_data.sweep.reconcile_revision);
            break;

        case ETCD_EVENT_DNS_SWEEP:
            etcd_reconcile_dns_sweep(fastrg_ccb, ev->event_data.dns_sweep.keys,
                ev->event_data.dns_sweep.key_count, ev->event_data.dns_sweep.reconcile_revision);
            break;

        default:
            FastRG_LOG(WARN, fastrg_ccb->fp, NULL, NULL,
                "etcd_event_dispatch: unknown event kind %d", ev->kind);
            break;
    }
}
