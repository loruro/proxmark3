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
// Fudan Card Simulation
//-----------------------------------------------------------------------------

#include "fudansim.h"

#include <inttypes.h>

#include "iso14443a.h"
#include "BigBuf.h"
#include "string.h"
#include "mifareutil.h"
#include "fpgaloader.h"
#include "proxmark3_arm.h"
#include "cmd.h"
#include "protocols.h"
#include "appmain.h"
#include "util.h"
#include "commonutil.h"
#include "crc16.h"
#include "dbprint.h"
#include "ticks.h"
#include "parity.h"

#define FUDAN_BLOCK_SIZE            4
#define FUDAN_KEY_ADDR              8
#define FUDAN_MAXBLOCK_NON_WRITABLE 2
#define FUDAN_MAXBLOCK_UNPROTECTED  8
#define FUDAN_MAXBLOCK              16
#define FUDAN_MAX_FRAME_SIZE        8
#define FUDAN_MAX_PARITY_SIZE       1

#define CMD_REQ_LEN                 1
#define CMD_READ_LEN                4
#define CMD_WRITE1_LEN              4
#define CMD_WRITE2_LEN              6
#define CMD_AUTH_LEN                4

#define CRYPTO1_KEY_LEN             6
#define CRYPTO1_NT_LEN              4
#define CRYPTO1_NR_LEN              4
#define CRYPTO1_AR_LEN              4
#define CRYPTO1_AT_LEN              4

/**
*Fudan FM11RF005M simulate.
*
*@param flags: See pm3_cmd.h for the full definitions
*@param exitAfterNReads, exit simulation after n blocks have been read, 0 is infinite ...
*/
void Fudansim(uint16_t flags, uint8_t exitAfterNReads, uint8_t *uid, uint16_t atqa, uint8_t sak) {
    uint8_t cardSTATE = MFEMUL_NOFIELD;
    uint32_t authTimer = 0;
    bool isAuth = false;

    uint8_t cardWRBL = 0;
    uint8_t cardAUTHSC = 0; //todo: needed?
    uint8_t cardMaxSEC = 16;//MifareMaxSector(flags); //todo: needed?

    struct Crypto1State mpcs = {0, 0};
    struct Crypto1State *pcs = &mpcs;

    uint32_t numReads = 0; // Counts numer of times reader reads a block

    // Authenticate response - nonce
    uint8_t rAUTH_NT[4] = {0, 0, 0, 1}; //todo
    uint32_t nonce = 0;

    const tUart14a *uart = GetUart14a();

    // free eventually allocated BigBuf memory but keep Emulator Memory
    BigBuf_free_keep_EM(); //todo: needed?

    // We need to listen to the high-frequency, peak-detected path.
    iso14443a_setup(FPGA_HF_ISO14443A_TAGSIM_LISTEN);

    // clear trace
    clear_trace();
    set_tracing(true);
    LED_D_ON();
    ResetSspClk();

    // uint8_t *p_em = BigBuf_get_EM_addr(); //todo: needed?

    int counter = 0;
    bool finished = false;
    bool button_pushed = BUTTON_PRESS();
    while ((button_pushed == false) && (finished == false)) {
        uint8_t receivedCmd[FUDAN_MAX_FRAME_SIZE] = {0x00};
        uint8_t receivedCmd_dec[FUDAN_MAX_FRAME_SIZE] = {0x00};
        uint8_t receivedCmd_par[FUDAN_MAX_PARITY_SIZE] = {0x00};
        uint16_t receivedCmd_len;
        uint8_t response[FUDAN_MAX_FRAME_SIZE] = {0x00};
        uint8_t response_par[FUDAN_MAX_PARITY_SIZE] = {0x00};

        WDT_HIT();

        if (counter == 1000) {
            if (data_available()) {
                Dbprintf("----------- " _GREEN_("BREAKING") " ----------");
                break;
            }
            counter = 0;
        } else {
            counter++;
        }

        FpgaEnableTracing();
        // Now, get data
        int res = EmGetCmd(receivedCmd, sizeof(receivedCmd), &receivedCmd_len, receivedCmd_par);

        if (res == 2) { // Field is off!
            // FpgaDisableTracing();
            LEDsoff();
            cardSTATE = MFEMUL_NOFIELD;
            if (g_dbglevel >= DBG_EXTENDED) Dbprintf("cardSTATE = MFEMUL_NOFIELD");
            continue;
        } else if (res == 1) { // button pressed
            FpgaDisableTracing();
            button_pushed = true;
            if (g_dbglevel >= DBG_EXTENDED) Dbprintf("Button pressed");
            break;
        } else if (res == 0 && cardSTATE == MFEMUL_NOFIELD) {
            cardSTATE = MFEMUL_IDLE;
            if (g_dbglevel >= DBG_EXTENDED) Dbprintf("cardSTATE = MFEMUL_IDLE");
        }

        switch (cardSTATE) {
            case MFEMUL_NOFIELD: {
                if (g_dbglevel >= DBG_EXTENDED) Dbprintf("MFEMUL_NOFIELD"); //todo: check why 2x26
                break;
            }
            case MFEMUL_IDLE: {
                LogTrace(uart->output, uart->len, uart->startTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->endTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->parity, true); //todo: why
                if (g_dbglevel >= DBG_EXTENDED) Dbprintf("MFEMUL_IDLE");

                // REQA or WUPA
                // Standard REQA/WUPA short frames are handled normally.
                // FM11RF005M quirk: the same REQ match is also applied to byte frames, using only the final 7 on-air bits before EOF.
                // b2..b7 + odd parity must match REQA 0b0110010 or WUPA 0b0100101. Earlier bits are ignored.
                // This quirk is not implemented here.
                if (receivedCmd_len == CMD_REQ_LEN && (receivedCmd[0] == ISO14443A_CMD_REQA || receivedCmd[0] == ISO14443A_CMD_WUPA)) {
                    uint32_t selTimer = GetTickCount();

                    static uint8_t rATQA_FM11RF005M[]  = {0x05, 0x00}; // indicate FM11RF005M
                    EmSendCmd(rATQA_FM11RF005M, sizeof(rATQA_FM11RF005M));

                    FpgaDisableTracing();

                    // init crypto block
                    crypto1_deinit(pcs);
                    isAuth = false;
                    nonce = prng_successor(selTimer, 32);

                    LED_B_ON();
                    cardSTATE = MFEMUL_WORK;

                    break;
                }
                break;
            }

            // WORK
            case MFEMUL_WORK: {
                if (receivedCmd_len == 0) {
                    if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] NO CMD received");
                    break;
                }

                if (isAuth) {
                    // decrypt seqence
                    mf_crypto1_decryptEx(pcs, receivedCmd, receivedCmd_len, receivedCmd_dec);
                    if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] Decrypt sequence");
                } else {
                    // Data in clear
                    memcpy(receivedCmd_dec, receivedCmd, receivedCmd_len);
                }

                // all commands must have a valid CRC
                if (CheckCrc14A(receivedCmd_dec, receivedCmd_len) == false) {
                    EmSend4bit(CARD_NACK_PA);
                    FpgaDisableTracing();

                    if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] All commands must have a valid CRC %02X (%d)", receivedCmd_dec, receivedCmd_len);
                    cardSTATE_TO_IDLE();
                    break;
                }

                if (receivedCmd_len == CMD_AUTH_LEN && receivedCmd_dec[0] == MIFARE_AUTH_KEYA) { // TODO: is nested auth allowed

                    // Reader asks for AUTH: 60 XX
                    // XX: Block number

                    authTimer = GetTickCount();

                    // received block num -> sector
                    // Example: 60  [00]
                    cardAUTHSC = MifareBlockToSector(receivedCmd_dec[1]); // TODO: is address used for anything?

                    // Fudan stores a 4-byte key. Crypto1 uses that key padded with two trailing 0x00 bytes to make 6 bytes.
                    uint8_t key_bytes[CRYPTO1_KEY_LEN] = {0x00};
                    emlGetMem_xt(key_bytes, FUDAN_KEY_ADDR, 1, FUDAN_BLOCK_SIZE);
                    uint64_t key = bytes_to_num(key_bytes, CRYPTO1_KEY_LEN);

                    if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] KEY: %012" PRIx64, key);

                    // sector out of range - do not respond
                    if ((cardAUTHSC >= 16) && (flags & FLAG_MF_ALLOW_OOB_AUTH) == 0) { // TODO: check if needed
                        cardSTATE_TO_IDLE();
                        if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] Out of range sector %d(0x%02x) >= %d(0x%02x)", cardAUTHSC, cardAUTHSC, cardMaxSEC, cardMaxSEC);
                        LogTrace(uart->output, uart->len, uart->startTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->endTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->parity, true);
                        break;
                    }

                    // first authentication
                    crypto1_deinit(pcs);

                    // Load key into crypto
                    crypto1_init(pcs, key);
                    if (!isAuth) { // TODO:
                        // Receive Cmd in clear txt
                        // Update crypto state (NONCE). It seems that Fudan doesn't use UID in seed calculation.
                        crypto1_word(pcs, nonce, 0);
                        num_to_bytes(nonce, 4, rAUTH_NT);
                        EmSendCmd(rAUTH_NT, sizeof(rAUTH_NT));
                        FpgaDisableTracing();

                        if (g_dbglevel >= DBG_EXTENDED) {
                            Dbprintf("[MFEMUL_WORK] Reader authenticating for block %d (0x%02x) with key - nonce: %08X",
                                     receivedCmd_dec[1],
                                     receivedCmd_dec[1],
                                     nonce
                                    );
                        }
                    } else {
                        // TODO: Should I return anything?
                    }

                    cardSTATE = MFEMUL_AUTH1;
                    if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] cardSTATE = MFEMUL_AUTH1 - rAUTH_NT: %02X", rAUTH_NT);
                    break;
                }

                // case MFEMUL_WORK => CMD READ block
                if (receivedCmd_len == CMD_READ_LEN && receivedCmd_dec[0] == ISO14443A_CMD_READBLOCK) {
                    uint8_t blockNo = receivedCmd_dec[1];
                    //todo: return 0xff for 8
                    if (g_dbglevel >= DBG_EXTENDED)
                        Dbprintf("[MFEMUL_WORK] Reader reading block %d (0x%02x)", blockNo, blockNo);

                    if ((blockNo >= FUDAN_MAXBLOCK_UNPROTECTED && !isAuth) || blockNo >= FUDAN_MAXBLOCK) {
                        EmSend4bit(CARD_NACK_IV);
                        FpgaDisableTracing();
                        if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] Data block %d (0x%02x) cannot be read without authentication or it is out of range", blockNo, blockNo);
                        cardSTATE_TO_IDLE();
                        break;
                    }

                    emlGetMem_xt(response, blockNo, 1, FUDAN_BLOCK_SIZE);

                    if (g_dbglevel >= DBG_EXTENDED)  {
                        Dbprintf("[MFEMUL_WORK - ISO14443A_CMD_READBLOCK] Data Block[%d]: %02x%02x%02x%02x", blockNo,
                                 response[0], response[1], response[2], response[3]);
                    }

                    AddCrc14A(response, FUDAN_BLOCK_SIZE);
                    if (isAuth) {
                        mf_crypto1_encrypt(pcs, response, FUDAN_BLOCK_SIZE + CRC16_SIZE, response_par);
                        EmSendCmdPar(response, FUDAN_BLOCK_SIZE + CRC16_SIZE, response_par);
                    } else {
                        EmSendCmd(response, FUDAN_BLOCK_SIZE + CRC16_SIZE);
                    }

                    FpgaDisableTracing();

                    if (g_dbglevel >= DBG_EXTENDED) {
                        Dbprintf("[MFEMUL_WORK - EmSendCmdPar] Data Block[%d]: %02x%02x%02x%02x", blockNo,
                                 response[0], response[1], response[2], response[3]);
                    }

                    numReads++;
                    if (exitAfterNReads > 0 && numReads == exitAfterNReads) {
                        Dbprintf("[MFEMUL_WORK] " _YELLOW_("%u") " reads done, exiting", numReads);
                        finished = true;
                    }
                    break;
                } // End receivedCmd_dec[0] == ISO14443A_CMD_READBLOCK

                // TODO: This code is not tested
                // case MFEMUL_WORK => CMD WRITEBLOCK
                if (receivedCmd_len == CMD_WRITE1_LEN && receivedCmd_dec[0] == ISO14443A_CMD_WRITEBLOCK) {
                    uint8_t blockNo = receivedCmd_dec[1];
                    if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] RECV 0xA0 write block %d (%02x)", blockNo, blockNo);

                    if (!isAuth || blockNo < FUDAN_MAXBLOCK_NON_WRITABLE || blockNo >= FUDAN_MAXBLOCK) {
                        EmSend4bit(CARD_NACK_IV);
                        FpgaDisableTracing();
                        if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] Not authenticated or block %d (0x%02x) is unwritable or is out of range", blockNo, blockNo);
                        cardSTATE_TO_IDLE();
                        break;
                    }

                    EmSend4bit(isAuth ? mf_crypto1_encrypt4bit(pcs, CARD_ACK) : CARD_ACK); // TODO: should it be encrypted?
                    FpgaDisableTracing();

                    cardWRBL = blockNo;
                    cardSTATE = MFEMUL_WRITEBL2;
                    if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WORK] cardSTATE = MFEMUL_WRITEBL2");
                    break;
                }

                // case MFEMUL_WORK => command not allowed
                if (g_dbglevel >= DBG_EXTENDED) {
                    Dbprintf("Received command not allowed, nacking");
                }
                EmSend4bit(CARD_NACK_PA);
                cardSTATE_TO_IDLE();
                // TODO: czy popsucie auth?
                FpgaDisableTracing();
                break;
            }

            // AUTH1
            case MFEMUL_AUTH1: {
                if (g_dbglevel >= DBG_EXTENDED) {
                    Dbprintf("[MFEMUL_AUTH1] Enter case");
                }

                if (receivedCmd_len != (CRYPTO1_NR_LEN + CRYPTO1_AR_LEN)) {
                    cardSTATE_TO_IDLE();
                    LogTrace(uart->output, uart->len, uart->startTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->endTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->parity, true);
                    if (g_dbglevel >= DBG_EXTENDED) {
                        Dbprintf("MFEMUL_AUTH1: receivedCmd_len != %d (%d) => cardSTATE_TO_IDLE())", CRYPTO1_NR_LEN + CRYPTO1_AR_LEN, receivedCmd_len);
                    }
                    break;
                }

                uint32_t nr = bytes_to_num(receivedCmd, CRYPTO1_NR_LEN);
                uint32_t ar = bytes_to_num(&receivedCmd[CRYPTO1_NR_LEN], CRYPTO1_AR_LEN);

                // --- crypto
                crypto1_word(pcs, nr, 1);
                uint32_t cardRr = ar ^ crypto1_word(pcs, 0, 0);

                // test if auth KO
                if (cardRr != prng_successor(nonce, 64)) {
                    if (g_dbglevel >= DBG_EXTENDED) {
                        Dbprintf("[MFEMUL_AUTH1] AUTH FAILED. [nr=%08x  cardRr=%08x] [nt=%08x succ=%08x]"
                                 , nr
                                 , cardRr
                                 , nonce // nt
                                 , prng_successor(nonce, 64)
                                );
                    }
                    cardSTATE_TO_IDLE();
                    // Really tags not respond NACK on invalid authentication
                    LogTrace(uart->output, uart->len, uart->startTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->endTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->parity, true);
                    break;
                }

                uint32_t ans = prng_successor(nonce, 96);
                num_to_bytes(ans, CRYPTO1_AT_LEN, response);
                mf_crypto1_encrypt(pcs, response, CRYPTO1_AT_LEN, response_par);
                EmSendCmdPar(response, CRYPTO1_AT_LEN, response_par);

                FpgaDisableTracing();

                if (g_dbglevel >= DBG_EXTENDED) {
                    Dbprintf("[MFEMUL_AUTH1] AUTH COMPLETED. time=%d",
                             GetTickCountDelta(authTimer)
                            );
                }
                LED_C_ON();
                cardSTATE = MFEMUL_WORK;
                isAuth = true;
                if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_AUTH1] cardSTATE = MFEMUL_WORK");
                break;
            }

            // WRITE BL2
            case MFEMUL_WRITEBL2: { // TODO: This code is not tested
                if (receivedCmd_len == CMD_WRITE2_LEN) {
                    // Should not be reachable with isAuth == false
                    mf_crypto1_decryptEx(pcs, receivedCmd, receivedCmd_len, receivedCmd_dec);

                    if (CheckCrc14A(receivedCmd_dec, receivedCmd_len)) {
                        emlSetMem_xt(receivedCmd_dec, cardWRBL, 1, FUDAN_BLOCK_SIZE);
                        EmSend4bit(mf_crypto1_encrypt4bit(pcs, CARD_ACK)); // always ACK?
                        FpgaDisableTracing();

                        cardSTATE = MFEMUL_WORK;
                        if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WRITEBL2] cardSTATE = MFEMUL_WORK");
                        break;
                    }
                }
                cardSTATE_TO_IDLE();
                if (g_dbglevel >= DBG_EXTENDED) Dbprintf("[MFEMUL_WRITEBL2] cardSTATE = MFEMUL_IDLE");
                LogTrace(uart->output, uart->len, uart->startTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->endTime * 16 - DELAY_AIR2ARM_AS_TAG, uart->parity, true);
                break;
            }
        }  // End Switch Loop

        button_pushed = BUTTON_PRESS();
    }  // End While Loop

    FpgaDisableTracing();

    if (g_dbglevel >= DBG_ERROR) {
        Dbprintf("Emulator stopped. Tracing: %d  trace length: %d ", get_tracing(), BigBuf_get_traceLen());
    }

    FpgaWriteConfWord(FPGA_MAJOR_MODE_OFF);
    LEDsoff();
    set_tracing(false);
    BigBuf_free_keep_EM();
}
