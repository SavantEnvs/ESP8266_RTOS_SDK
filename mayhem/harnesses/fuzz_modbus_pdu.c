/* components/freemodbus slave PDU handlers (modbus/functions/*.c): the request decoding a
 * Modbus RTU/ASCII/TCP slave runs on every frame from the bus/network. Byte 0 is the function
 * code, dispatched through the same function-code -> handler table eMBPoll() uses (mb.c
 * xFuncHandlers); the PDU buffer is the frame as the transport layer hands it over (function
 * code first) in a buffer of the maximum PDU size, as the RTU/TCP receive buffers are.
 * The register callbacks are the application side, backed by small arrays with the bounds
 * checks the freemodbus demos use. */
#include <stdint.h>
#include <string.h>
#include "port.h"
#include "mb.h"
#include "mbframe.h"
#include "mbproto.h"
#include "mbfunc.h"

#define NREG 64
static USHORT holding[NREG], input[NREG];
static UCHAR coils[NREG / 8], discrete[NREG / 8];

void vMBPortEnterCritical(void) {}
void vMBPortExitCritical(void) {}

eMBErrorCode eMBRegInputCB(UCHAR *buf, USHORT addr, USHORT n) {
    if (addr < 1 || addr - 1 + n > NREG) return MB_ENOREG;
    for (USHORT i = 0; i < n; i++) { *buf++ = input[addr - 1 + i] >> 8; *buf++ = input[addr - 1 + i] & 0xff; }
    return MB_ENOERR;
}
eMBErrorCode eMBRegHoldingCB(UCHAR *buf, USHORT addr, USHORT n, eMBRegisterMode mode) {
    if (addr < 1 || addr - 1 + n > NREG) return MB_ENOREG;
    for (USHORT i = 0; i < n; i++) {
        USHORT *r = &holding[addr - 1 + i];
        if (mode == MB_REG_READ) { *buf++ = *r >> 8; *buf++ = *r & 0xff; }
        else { *r = (USHORT)(buf[0] << 8 | buf[1]); buf += 2; }
    }
    return MB_ENOERR;
}
static eMBErrorCode bits(UCHAR *arr, UCHAR *buf, USHORT addr, USHORT n, int write) {
    if (addr < 1 || addr - 1 + n > NREG) return MB_ENOREG;
    USHORT a = addr - 1;
    for (USHORT i = 0; i < n; i++) {
        USHORT b = a + i;
        if (write) {
            if (buf[i / 8] >> (i % 8) & 1) arr[b / 8] |= 1 << (b % 8); else arr[b / 8] &= ~(1 << (b % 8));
        } else {
            if (i % 8 == 0) buf[i / 8] = 0;
            buf[i / 8] |= (arr[b / 8] >> (b % 8) & 1) << (i % 8);
        }
    }
    return MB_ENOERR;
}
eMBErrorCode eMBRegCoilsCB(UCHAR *buf, USHORT addr, USHORT n, eMBRegisterMode mode) {
    return bits(coils, buf, addr, n, mode == MB_REG_WRITE);
}
eMBErrorCode eMBRegDiscreteCB(UCHAR *buf, USHORT addr, USHORT n) { return bits(discrete, buf, addr, n, 0); }

typedef eMBException (*handler_t)(UCHAR *, USHORT *);
static const struct { UCHAR code; handler_t fn; } handlers[] = {
    {MB_FUNC_READ_INPUT_REGISTER, eMBFuncReadInputRegister},
    {MB_FUNC_READ_HOLDING_REGISTER, eMBFuncReadHoldingRegister},
    {MB_FUNC_WRITE_MULTIPLE_REGISTERS, eMBFuncWriteMultipleHoldingRegister},
    {MB_FUNC_WRITE_REGISTER, eMBFuncWriteHoldingRegister},
    {MB_FUNC_READWRITE_MULTIPLE_REGISTERS, eMBFuncReadWriteMultipleHoldingRegister},
    {MB_FUNC_READ_COILS, eMBFuncReadCoils},
    {MB_FUNC_WRITE_SINGLE_COIL, eMBFuncWriteCoil},
    {MB_FUNC_WRITE_MULTIPLE_COILS, eMBFuncWriteMultipleCoils},
    {MB_FUNC_READ_DISCRETE_INPUTS, eMBFuncReadDiscreteInputs},
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static UCHAR frame[MB_PDU_SIZE_MAX];
    if (size < 1 || size > MB_PDU_SIZE_MAX) return -1; /* transport never delivers more */
    memset(holding, 0, sizeof(holding)); memset(input, 0x5a, sizeof(input));
    memset(coils, 0, sizeof(coils)); memset(discrete, 0xa5, sizeof(discrete));
    memset(frame, 0, sizeof(frame));
    memcpy(frame, data, size);
    USHORT len = (USHORT)size;
    for (size_t i = 0; i < sizeof(handlers) / sizeof(handlers[0]); i++)
        if (handlers[i].code == frame[MB_PDU_FUNC_OFF]) { (void)handlers[i].fn(frame, &len); break; }
    return 0;
}
