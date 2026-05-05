#!/usr/bin/bash

if [[ ! -d "./data" ]]; then
  mkdir "./data"
fi

echo '' | as -o ./data/stub.o
objcopy --strip-all ./data/stub.o ./data/base.elf
python3 gendwarf.py

objcopy \
  --add-section .debug_abbrev=./data/debug_abbrev.bin \
  --add-section .debug_info=./data/debug_info.bin \
  --set-section-flags .debug_abbrev=readonly,debug \
  --set-section-flags .debug_info=readonly,debug \
  ./data/base.elf gendwarf