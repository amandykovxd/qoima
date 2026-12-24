/* Raspberry Pi Pico 2: RP2350A with 4 MiB of QSPI flash. */
MEMORY {
    FLASH : ORIGIN = 0x10000000, LENGTH = 4096K
    /* SRAM0-7, striped. SRAM8 and SRAM9 are left out. */
    RAM : ORIGIN = 0x20000000, LENGTH = 512K
}

SECTIONS {
    /* The boot ROM looks for the IMAGE_DEF block in the first 4 KiB. */
    .start_block : ALIGN(4)
    {
        __start_block_addr = .;
        KEEP(*(.start_block));
        KEEP(*(.boot_info));
    } > FLASH
} INSERT AFTER .vector_table;

/* .text follows the boot block, 8-byte aligned as cortex-m-rt expects. */
_stext = ALIGN(ADDR(.start_block) + SIZEOF(.start_block), 8);

SECTIONS {
    .bi_entries : ALIGN(4)
    {
        __bi_entries_start = .;
        KEEP(*(.bi_entries));
        . = ALIGN(4);
        __bi_entries_end = .;
    } > FLASH
} INSERT AFTER .text;

SECTIONS {
    .end_block : ALIGN(4)
    {
        __end_block_addr = .;
        KEEP(*(.end_block));
    } > FLASH
} INSERT AFTER .uninit;

PROVIDE(start_to_end = __end_block_addr - __start_block_addr);
PROVIDE(end_to_start = __start_block_addr - __end_block_addr);
