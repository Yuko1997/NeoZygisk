#pragma once

#include <cstdint>
#include <string>

#include "neozygisk_ctl_uapi.h"

namespace kernel_ctl {

bool ping(uint32_t *caps_out = nullptr);
int open_lifecycle();
bool read_status(uint32_t target, std::string &out);
bool write_cmd(uint32_t target, const std::string &cmd);

}  // namespace kernel_ctl
