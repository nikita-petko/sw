// backend::calc_checksums for the Linux backends (NFQUEUE and lindivert): the engine recomputes the checksums of a packet it modified
// before sending it back, and both backends hand the bytes to the kernel as they are.
#include <cerrno>
#include <cstring>

#include <cstdint>

#include "lindivert.h"
#include "log.h"
#include "packet_backend.h"

namespace backend {

void calc_checksums(uint8_t* packet, uint32_t length)
{
	if (lindivert_calc_checksums(packet, length) < 0)
		LOG_WARN_GROUP(logging::group::backend, "failed to calculate packet checksums: %s", std::strerror(errno));
}
}  // namespace backend
