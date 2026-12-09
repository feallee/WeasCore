/* rvmodel_macros.h - WeasCore RV32IMAC 的 ACT4 模型约定
 * SPDX-License-Identifier: Apache-2.0
 *
 * 与 weas-sim 的 --arch-test 协议一致：
 *   tohost = 1 -> PASS, tohost = 3 -> FAIL
 *   控制台：tohost 低字写字符，tohost+4 写 0x01010000 (HTIF device=1, cmd=1)
 */
#ifndef _RVMODEL_MACROS_H
#define _RVMODEL_MACROS_H

#define RVMODEL_DATA_SECTION \
        .pushsection .tohost,"aw",@progbits;                 \
        .balign 8; .global tohost; tohost: .dword 0;          \
        .balign 8; .global fromhost; fromhost: .dword 0;      \
        .popsection

#define STANDARD_SM_SUPPORTED

#define RVMODEL_HALT_PASS                                     \
        li x1, 1                              ;               \
        la t0, tohost                         ;               \
9:                                            ;               \
        sw x1, 0(t0)                          ;               \
        sw x0, 4(t0)                          ;               \
        j 9b                                  ;

#define RVMODEL_HALT_FAIL                                     \
        li x1, 3                              ;               \
        la t0, tohost                         ;               \
8:                                            ;               \
        sw x1, 0(t0)                          ;               \
        sw x0, 4(t0)                          ;               \
        j 8b                                  ;

#define RVMODEL_IO_INIT(_R1, _R2, _R3)

#define RVMODEL_IO_WRITE_STR(_R1, _R2, _R3, _STR_PTR)         \
1:                                            ;               \
        lbu _R1, 0(_STR_PTR)                  ;               \
        beqz _R1, 3f                          ;               \
2:                                            ;               \
        la _R2, tohost                        ;               \
        sw _R1, 0(_R2)                        ;               \
        li _R1, 0x01010000                    ;               \
        sw _R1, 4(_R2)                        ;               \
        addi _STR_PTR, _STR_PTR, 1            ;               \
        j 1b                                  ;               \
3:

#define RVMODEL_ACCESS_FAULT_ADDRESS 0x00000000
#define RVMODEL_INTERRUPT_LATENCY 1
#define RVMODEL_MAX_CYCLES_PER_TIMER_TICK 1
#define RVMODEL_TIMER_INT_SOON_DELAY 100

#endif /* _RVMODEL_MACROS_H */
