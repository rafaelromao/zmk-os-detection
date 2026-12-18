/*
 * Copyright (c) 2026 Rafael Romão
 * SPDX-License-Identifier: MIT
 */

#include <assert.h>
#include <stdio.h>

#include "os_detection_internal.h"

const int report_map = 1, hids_info = 2, pnp_id = 3, appearance = 4;
static struct bt_conn_cb *connections;
static struct bt_conn_auth_info_cb *pairing;
static const struct bt_gatt_authorization_cb *authorization;
static struct k_work_delayable *queue[CONFIG_BT_MAX_CONN];
static size_t queue_size;
static int64_t now;
static int verdict_count;
static uint8_t verdict_profile;
static enum zmk_os verdict;

void bt_conn_cb_register(struct bt_conn_cb *callbacks) { connections = callbacks; }
int bt_conn_auth_info_cb_register(struct bt_conn_auth_info_cb *callbacks) {
    pairing = callbacks;
    return 0;
}
void bt_gatt_cb_register(struct bt_gatt_cb *callbacks) {}
int bt_gatt_authorization_cb_register(const struct bt_gatt_authorization_cb *callbacks) {
    authorization = callbacks;
    return 0;
}

void k_work_init_delayable(struct k_work_delayable *work, void (*handler)(struct k_work *)) {
    assert(queue_size < CONFIG_BT_MAX_CONN);
    work->work.handler = handler;
    work->due = -1;
    queue[queue_size++] = work;
}

int64_t k_uptime_get(void) { return now; }

int k_work_reschedule(struct k_work_delayable *work, int delay) {
    work->due = now + delay;
    return 0;
}

int k_work_cancel_delayable(struct k_work_delayable *work) {
    work->due = -1;
    return 0;
}

void zmk_os_detection_report_ble(uint8_t profile, enum zmk_os detected) {
    verdict_count++;
    verdict_profile = profile;
    verdict = detected;
}

static void read_attribute(struct bt_conn *peer, const int *uuid) {
    struct bt_gatt_attr attribute = {.uuid = uuid};
    if (authorization) {
        assert(authorization->read_authorize(peer, &attribute));
    }
}

static void advance(int ms) {
    now += ms;
    for (size_t i = 0; i < queue_size; i++) {
        struct k_work_delayable *entry = queue[i];
        if (entry->due >= 0 && entry->due <= now) {
            entry->due = -1;
            entry->work.handler(&entry->work);
        }
    }
}

int main(void) {
    assert(init_observer() == 0);
    struct bt_conn peer = {.index = 0, .role = BT_CONN_ROLE_PERIPHERAL, .profile = 1};
    connections->connected(&peer, 0);
    read_attribute(&peer, BT_UUID_GAP_APPEARANCE);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    if (verdict_count != 1 || verdict_profile != 1 || verdict != ZMK_OS_LINUX) {
        fputs("GAP Appearance read did not select Linux on the peer's profile\n", stderr);
        return 1;
    }
    puts("BLE GAP Appearance selects Linux");

    connections->disconnected(&peer, 0);
    peer.profile = -1;
    connections->connected(&peer, 0);
    read_attribute(&peer, BT_UUID_GAP_APPEARANCE);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS * 2);
    assert(verdict_count == 1);
    peer.profile = 0;
    if (pairing) {
        pairing->pairing_complete(&peer, true);
    }
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    if (verdict_count != 2 || verdict_profile != 0 || verdict != ZMK_OS_LINUX) {
        fputs("GAP Appearance read before bonding was lost\n", stderr);
        return 1;
    }
    puts("BLE discovery before bonding selects Linux on the assigned profile");

    connections->disconnected(&peer, 0);
    peer.profile = 1;
    connections->connected(&peer, 0);
    read_attribute(&peer, BT_UUID_HIDS_REPORT_MAP);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS - 1);
    assert(verdict_count == 2);
    read_attribute(&peer, BT_UUID_GAP_APPEARANCE);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    assert(verdict_count == 3 && verdict_profile == 1 && verdict == ZMK_OS_LINUX);

    connections->disconnected(&peer, 0);
    connections->connected(&peer, 0);
    read_attribute(&peer, BT_UUID_HIDS_REPORT_MAP);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    assert(verdict_count == 4 && verdict_profile == 1 && verdict == ZMK_OS_MACOS);

    connections->disconnected(&peer, 0);
    peer.profile = -1;
    connections->connected(&peer, 0);
    read_attribute(&peer, BT_UUID_GAP_APPEARANCE);
    connections->disconnected(&peer, 0);
    peer.profile = 0;
    connections->connected(&peer, 0);
    assert(pairing);
    pairing->pairing_complete(&peer, true);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    assert(verdict_count == 4);

    const int battery_level = 5;
    read_attribute(&peer, &battery_level);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    assert(verdict_count == 4);

    struct bt_conn split = {.index = 1, .role = 0, .profile = 0};
    connections->connected(&split, 0);
    read_attribute(&split, BT_UUID_GAP_APPEARANCE);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    assert(verdict_count == 4);

    connections->disconnected(&peer, 0);
    peer.profile = -1;
    connections->connected(&peer, 0);
    read_attribute(&peer, BT_UUID_GAP_APPEARANCE);
    pairing->pairing_failed(&peer, BT_SECURITY_ERR_AUTH_FAIL);
    peer.profile = 1;
    pairing->pairing_complete(&peer, true);
    advance(CONFIG_ZMK_OS_DETECTION_BLE_SETTLE_MS);
    assert(verdict_count == 4);

    puts("BLE observes the whole discovery window and ignores unrelated or abandoned reads");
}
