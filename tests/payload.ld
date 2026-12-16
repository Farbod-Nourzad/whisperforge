SECTIONS {
  .text : {
    *(.text$wf_entry_point)
    *(.text.*)
    *(.text)
    *(.rdata*)
    *(.data)
    *(.bss*)
  }
}
