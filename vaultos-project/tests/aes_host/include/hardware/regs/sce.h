/*
 * HOST STUB of hardware/regs/sce.h for the AES driver tests. The AES
 * registers and buffers are plain variables owned by aes_sim.c. This is a
 * simulation of the register interface, NOT the SCE peripheral.
 */
#ifndef AES_HOST_SCE_H
#define AES_HOST_SCE_H
#include <stdint.h>

extern volatile uint32_t sim_crfunc, sim_ar, sim_srmfsm, sim_fr, sim_opt1, sim_opt2, sim_opt3;
extern volatile uint32_t sim_scemode, sim_subclken;
extern volatile uint32_t sim_key_buf[64], sim_in_buf[64], sim_out_buf[64];
/* Every access to AES_FR goes through this function so the simulated engine
 * can count polls. It returns the register's address. */
extern volatile uint32_t *sim_fr_lv(void);

#define SCE_SCEMODE   sim_scemode
#define SCE_SUBCLKEN  sim_subclken
#define AES_CRFUNC    sim_crfunc
#define AES_AR        sim_ar
#define AES_SRMFSM    sim_srmfsm
#define AES_FR        (*sim_fr_lv())
#define AES_OPT1      sim_opt1
#define AES_OPT2      sim_opt2
#define AES_OPT3      sim_opt3
#define AES_KEY_BUF   sim_key_buf
#define AES_IN_BUF    sim_in_buf
#define AES_OUT_BUF   sim_out_buf

#define AES_FUNC_KS   0x00
#define AES_FUNC_ENC  0x01
#define AES_FUNC_DEC  0x02
#endif
