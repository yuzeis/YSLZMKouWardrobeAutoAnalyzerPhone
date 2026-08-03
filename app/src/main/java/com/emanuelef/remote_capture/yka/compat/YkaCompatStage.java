package com.emanuelef.remote_capture.yka.compat;

/** Observable milestones used by the Android capture integration. */
public enum YkaCompatStage {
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
