LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
# libvrshell_aio.so — the native half of the Vector module. Same feature TUs as the other
# deliveries (src/merge/*_tu.cpp wrapping src/features/*.cpp, -DAIO_MERGE_BUILD so only the
# orchestrator starts them), plus core/vector_entry.cpp for JNI_OnLoad.
# -DAIO_NO_PLAYER_TU: the standalone player TU is left out; the AIO locomotion hook already
# provides position capture / teleport / walk and the player TU still has fixed 206 offsets.
LOCAL_MODULE     := vrshell_aio
LOCAL_SRC_FILES  := ../../src/core/orchestrator.cpp ../../src/core/vector_entry.cpp \
                    ../../src/merge/aio_tu.cpp ../../src/merge/rendertrace_tu.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/../../src/common $(LOCAL_PATH)/../../src/features $(LOCAL_PATH)/../../src/core
LOCAL_CPPFLAGS   := -std=c++17 -fvisibility=hidden -fexceptions -frtti -Os -Wno-unused \
                    -DAIO_MERGE_BUILD -DAIO_NO_PLAYER_TU
# 16 KiB max page size so the .so can be mapped directly out of the apk on any kernel.
LOCAL_LDFLAGS    := -Wl,--no-gc-sections -Wl,-z,max-page-size=16384
LOCAL_LDLIBS     := -llog
include $(BUILD_SHARED_LIBRARY)
