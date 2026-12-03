# Cross-compilation Makefile for QNX SDP 8.0 (x86_64 QEMU & aarch64le Raspberry Pi 5)
# Requires QNX SDP 8.0 environment sourced: source ~/qnx800/qnxsdp-env.sh

ARCH ?= x86_64
ifeq ($(ARCH),aarch64le)
  QCC_VARIANT := gcc_ntoaarch64le
else
  QCC_VARIANT := gcc_ntox86_64
endif

OUT_DIR := build/$(ARCH)
TARGET  := $(OUT_DIR)/qnx8_rt_sensor_ipc
IFS     := $(OUT_DIR)/qnx8_pulse_$(ARCH).ifs

.PHONY: all clean ifs qemu

all: $(TARGET)

$(TARGET): qnx8_rt_sensor_ipc.c
	@mkdir -p $(OUT_DIR)
	qcc -V$(QCC_VARIANT) -O2 -Wall -Wextra $< -lslog2 -o $@

ifs: $(TARGET)
	mkifs -M qnx8_qemu_x86_64.build $(IFS)

qemu: ifs
	qemu-system-x86_64 -kernel $(IFS) -serial stdio -m 512M -smp 4

clean:
	rm -rf build
