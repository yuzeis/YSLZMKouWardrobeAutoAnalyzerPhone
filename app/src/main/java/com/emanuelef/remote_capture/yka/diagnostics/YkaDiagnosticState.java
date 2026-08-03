package com.emanuelef.remote_capture.yka.diagnostics;

/** Observable milestones for one YKAPhone capture session. */
public enum YkaDiagnosticState {
    START_REQUESTED,
    VPN_PERMISSION,
    FGS_STARTED,
    TUN_ESTABLISHED,
    NATIVE_LOOP,
    FIRST_PACKET,
    FIRST_TARGET_PACKET,
    FIRST_YKA_FRAME,
    EXPORTED,
    FAILED
}
