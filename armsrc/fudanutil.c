//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// Work with mifare cards.
//-----------------------------------------------------------------------------
#include "fudanutil.h"

#include <stdint.h>
#include <string.h>
#include "appmain.h"  // tearoff hook
#include "string.h"
#include "BigBuf.h"
#include "iso14443a.h"
#include "ticks.h"
#include "dbprint.h"
#include "parity.h"
#include "commonutil.h"
#include "crc16.h"
#include "protocols.h"
#include "desfire_crypto.h"
#include "mbedtls/aes.h"
#include "cmac_calc.h"
#include "mifareutil.h"

void emlClearMemFudan(void) {

    BigBuf_Clear_EM();

    const uint8_t cidmid[] = {0x05, 0x00, 0x02, 0x90}; //todo: more variants or comment
    const uint8_t uid[] = {0xDE, 0xAD, 0xBE, 0xEF};
    const uint8_t key[] = {0xff, 0xff, 0xff, 0xff};

    emlSetMem_xt((uint8_t *)cidmid, 0, 1, 4); //todo: define
    emlSetMem_xt((uint8_t *)uid, 1, 1, 4); //todo: define
    emlSetMem_xt((uint8_t *)key, 8, 1, 4); //todo: define
    return;
}
