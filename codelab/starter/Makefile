CC            := qcc
FLAGS         := -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2
SECPOLCOMPILE ?= secpolcompile
MKIFS         ?= mkifs
BUILD_DIR     := build

.PHONY: all clean resmgr-demo-image
all: $(BUILD_DIR)/minimal_resmgr vulnerable.secpol.bin fixed.secpol.bin

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/minimal_resmgr: minimal_resmgr.c | $(BUILD_DIR)
	$(CC) $(FLAGS) -o $@ $< -lsecpol

$(BUILD_DIR)/resmgr_client: resmgr_client.c | $(BUILD_DIR)
	$(CC) $(FLAGS) -o $@ $<

vulnerable.secpol.bin: vulnerable.secpol
	$(SECPOLCOMPILE) -o $@ $<

fixed.secpol.bin: fixed.secpol
	$(SECPOLCOMPILE) -o $@ $<

$(BUILD_DIR)/resmgr_demo.secpol.bin: resmgr_demo.secpol | $(BUILD_DIR)
	$(SECPOLCOMPILE) -o $@ $<

$(BUILD_DIR)/resmgr_demo.ifs: resmgr_demo.ifs.in $(BUILD_DIR)/resmgr_demo.secpol.bin $(BUILD_DIR)/minimal_resmgr $(BUILD_DIR)/resmgr_client
	$(MKIFS) $< $@

resmgr-demo-image: $(BUILD_DIR)/resmgr_demo.ifs

clean:
	rm -rf $(BUILD_DIR) minimal_resmgr resmgr_client vulnerable.secpol.bin fixed.secpol.bin
