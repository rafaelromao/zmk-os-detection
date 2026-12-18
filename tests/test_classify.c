/*
 * Copyright (c) 2026 Rafael Romão
 *
 * SPDX-License-Identifier: MIT
 *
 * The classifiers are the part of this module most likely to be wrong, and
 * the part hardest to reach on real hardware. They are kept free of Zephyr so
 * they can be exercised with nothing but a host compiler:
 *
 *     cc -I include -I src -o /tmp/t tests/test_classify.c && /tmp/t
 *
 * The sequences below are what each host is expected to do; if a capture from
 * a real machine disagrees, change the table, then the rule.
 */

#include <stdio.h>
#include <string.h>

#include "os_detection_internal.h"

static int failures;

static const char *os_name(enum zmk_os os) {
    switch (os) {
    case ZMK_OS_MACOS:
        return "macos";
    case ZMK_OS_LINUX:
        return "linux";
    default:
        return "unknown";
    }
}

static void check(const char *what, enum zmk_os got, enum zmk_os want) {
    if (got == want) {
        printf("  ok    %-42s -> %s\n", what, os_name(got));
        return;
    }
    printf("  FAIL  %-42s -> %s (wanted %s)\n", what, os_name(got), os_name(want));
    failures++;
}

/* --- USB ---------------------------------------------------------------- */

/* A 2-byte probe then a re-read at the advertised length, per descriptor. */
static void usb_macos(struct zmk_os_usb_stats *s) {
    memset(s, 0, sizeof(*s));
    for (int i = 0; i < 3; i++) {
        s->string_probe++; /* wLength = 2 */
        s->string_other++; /* wLength = 24, 24, 34 */
    }
    s->bos_seen = true;
    s->bos_wlength = 5;
}

/* Every string straight into the full buffer, including the language list. */
static void usb_linux(struct zmk_os_usb_stats *s) {
    memset(s, 0, sizeof(*s));
    s->string_full = 4; /* wLength = 255 each time */
    s->bos_seen = true;
    s->bos_wlength = 12;
}

/* --- BLE ---------------------------------------------------------------- */

static void ble_macos(struct zmk_os_ble_stats *s) {
    memset(s, 0, sizeof(*s));
    s->report_map = 1;
    s->att_mtu = 527;
}

static void ble_linux(struct zmk_os_ble_stats *s) {
    memset(s, 0, sizeof(*s));
    s->report_map = 1;
    s->hids_info = 1;
    s->pnp_id = 1;
    s->appearance = 1;
    s->att_mtu = 517;
}

/* --- signal ------------------------------------------------------------- */

static void check_bool(const char *what, bool got, bool want) {
    if (got == want) {
        printf("  ok    %-42s -> %s\n", what, got ? "yes" : "no");
        return;
    }
    printf("  FAIL  %-42s -> %s (wanted %s)\n", what, got ? "yes" : "no", want ? "yes" : "no");
    failures++;
}

/*
 * A receiver between the keyboard and the computer (the Universal Dongle)
 * tells the keyboard which OS the computer behind it runs. From the keyboard's
 * side that host is the receiver, so its own fingerprint says nothing about the
 * computer: the signal has to outrank it -- and has to leave every direct host
 * exactly as it was before a signal existed.
 */
static void test_signal(void) {
    static const uint8_t dongle[ZMK_OS_SIGNAL_PEER_LEN] = {1, 2, 3, 4, 5, 6, 7};
    static const uint8_t other[ZMK_OS_SIGNAL_PEER_LEN] = {7, 6, 5, 4, 3, 2, 1};
    static const uint8_t cleared[ZMK_OS_SIGNAL_PEER_LEN] = {0};
    const enum zmk_os all[] = {ZMK_OS_UNKNOWN, ZMK_OS_MACOS, ZMK_OS_LINUX};
    struct zmk_os_signal s;
    enum zmk_os decoded = ZMK_OS_LINUX;

    /* The wire values are those of enum zmk_os, so a receiver and this module
     * cannot disagree through a translation table. */
    check_bool("wire 0 is accepted", zmk_os_signal_decode(0, &decoded), true);
    check("wire 0 means unknown", decoded, ZMK_OS_UNKNOWN);
    check_bool("wire 1 is accepted", zmk_os_signal_decode(1, &decoded), true);
    check("wire 1 means macos", decoded, ZMK_OS_MACOS);
    check_bool("wire 2 is accepted", zmk_os_signal_decode(2, &decoded), true);
    check("wire 2 means linux", decoded, ZMK_OS_LINUX);
    check_bool("wire 3 is rejected", zmk_os_signal_decode(3, &decoded), false);
    check_bool("wire 255 is rejected", zmk_os_signal_decode(255, &decoded), false);

    /* Nothing was ever written: a direct host is judged by its fingerprint
     * alone, whatever that is. */
    memset(&s, 0, sizeof(s));
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        check("no signal: fingerprint passes through", zmk_os_resolve(&s, dongle, all[i]),
              all[i]);
    }

    check_bool("first write is a change", zmk_os_signal_store(&s, dongle, ZMK_OS_MACOS), true);
    check("signal outranks the fingerprint", zmk_os_resolve(&s, dongle, ZMK_OS_LINUX),
          ZMK_OS_MACOS);
    check_bool("the same write again is no change", zmk_os_signal_store(&s, dongle, ZMK_OS_MACOS),
               false);

    /* The receiver saying "I do not know" must not hand the decision back to
     * the receiver's own fingerprint, which describes the receiver. */
    check_bool("unknown after macos is a change", zmk_os_signal_store(&s, dongle, ZMK_OS_UNKNOWN),
               true);
    check("unknown signal does not fall back", zmk_os_resolve(&s, dongle, ZMK_OS_LINUX),
          ZMK_OS_UNKNOWN);

    /* The profile was cleared and given to another host: the old signal
     * belongs to the old peer and must not describe the new one. */
    zmk_os_signal_store(&s, dongle, ZMK_OS_LINUX);
    check("signal ignored for a different peer", zmk_os_resolve(&s, other, ZMK_OS_MACOS),
          ZMK_OS_MACOS);
    check("signal ignored once the profile is cleared", zmk_os_resolve(&s, cleared, ZMK_OS_MACOS),
          ZMK_OS_MACOS);
    check("signal is back with its own peer", zmk_os_resolve(&s, dongle, ZMK_OS_MACOS),
          ZMK_OS_LINUX);

    check_bool("a new peer's write replaces the old", zmk_os_signal_store(&s, other, ZMK_OS_MACOS),
               true);
    check("and now speaks for the new peer", zmk_os_resolve(&s, other, ZMK_OS_LINUX),
          ZMK_OS_MACOS);
    check("and no longer for the old one", zmk_os_resolve(&s, dongle, ZMK_OS_LINUX),
          ZMK_OS_LINUX);
}

int main(void) {
    struct zmk_os_usb_stats u;
    struct zmk_os_ble_stats b;

    printf("USB:\n");
    usb_macos(&u);
    check("macOS enumeration", zmk_os_classify_usb(&u), ZMK_OS_MACOS);
    usb_linux(&u);
    check("Linux enumeration", zmk_os_classify_usb(&u), ZMK_OS_LINUX);

    memset(&u, 0, sizeof(u));
    check("nothing observed", zmk_os_classify_usb(&u), ZMK_OS_UNKNOWN);

    /* A host cut off mid-enumeration: one probe, no re-read. Neither rule
     * should claim it -- an unknown host must stay unknown rather than fall
     * through to Linux. */
    memset(&u, 0, sizeof(u));
    u.string_probe = 1;
    check("probe with no re-read", zmk_os_classify_usb(&u), ZMK_OS_UNKNOWN);

    /* A probing host that also asked for 255 somewhere must not read as
     * Linux: the probe is the signal, and the Linux rule requires none. */
    memset(&u, 0, sizeof(u));
    u.string_probe = 1;
    u.string_other = 1;
    u.string_full = 1;
    check("probe plus a 255-byte read", zmk_os_classify_usb(&u), ZMK_OS_MACOS);

    printf("BLE:\n");
    ble_macos(&b);
    check("macOS discovery", zmk_os_classify_ble(&b), ZMK_OS_MACOS);
    ble_linux(&b);
    check("Linux discovery", zmk_os_classify_ble(&b), ZMK_OS_LINUX);

    memset(&b, 0, sizeof(b));
    check("nothing observed", zmk_os_classify_ble(&b), ZMK_OS_UNKNOWN);

    /* Battery polls and nothing else: no fingerprint attribute was read, so
     * there is nothing to go on. */
    memset(&b, 0, sizeof(b));
    b.att_mtu = 247;
    check("mtu only, no reads", zmk_os_classify_ble(&b), ZMK_OS_UNKNOWN);

    /* Appearance alone is enough -- PnP ID is optional on the host side. */
    memset(&b, 0, sizeof(b));
    b.report_map = 1;
    b.appearance = 1;
    check("appearance without pnp id", zmk_os_classify_ble(&b), ZMK_OS_LINUX);

    printf("signal:\n");
    test_signal();

    printf("\n%s\n", failures ? "FAILED" : "all passed");
    return failures ? 1 : 0;
}
