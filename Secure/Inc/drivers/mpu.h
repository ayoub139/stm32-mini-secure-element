#ifndef MPU_H
#define MPU_H
#include <stdint.h>

void mpu_init(void);
void mpu_test_write(void);
void mpu_test_exec(void);
void read_control(void);
void mpu_drop_privilege(void);

#endif 

