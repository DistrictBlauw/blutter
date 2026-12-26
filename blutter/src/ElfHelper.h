#pragma once
#include <stddef.h>
#include <stdint.h>
#include <memory>

struct LibAppInfo {
	struct Unmap {
		size_t size;
		void operator()(void* address) const noexcept;
	};
	using Mapping = std::unique_ptr<void, Unmap>;

	// Own the whole file. All pointers below are views into this mapping.
	Mapping mapping;
	const void* lib = mapping.get();
	size_t mapped_size = mapping.get_deleter().size;
	const uint8_t* vm_snapshot_data = nullptr;
	const uint8_t* vm_snapshot_instructions = nullptr;
	const uint8_t* isolate_snapshot_data = nullptr;
	const uint8_t* isolate_snapshot_instructions = nullptr;
};

class ElfHelper final
{
public:
	static LibAppInfo MapLibAppSo(const char* path);

private:
	ElfHelper() = delete;
	static void findSnapshots(LibAppInfo& info);
};
