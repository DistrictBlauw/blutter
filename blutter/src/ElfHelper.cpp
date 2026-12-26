#include "pch.h"
#include "ElfHelper.h"
PRAGMA_WARNING(push, 0)
#include <platform/elf.h>
PRAGMA_WARNING(pop)
#include <cstring>
#include <stdexcept>
#include <string_view>
#include <system_error>
#if defined(_WIN32) || defined(WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

#if defined(_WIN32) || defined(WIN32)
void LibAppInfo::Unmap::operator()(void* address) const noexcept
{
	UnmapViewOfFile(address);
}

static LibAppInfo::Mapping load_map_file(const char* path)
{
	using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
	HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (file == INVALID_HANDLE_VALUE)
		throw std::system_error(GetLastError(), std::system_category(), "CreateFile");
	Handle input(file, CloseHandle);
	LARGE_INTEGER length;
	if (!GetFileSizeEx(input.get(), &length))
		throw std::system_error(GetLastError(), std::system_category(), "GetFileSizeEx");
	if (length.QuadPart <= 0 || static_cast<uint64_t>(length.QuadPart) > SIZE_MAX)
		throw std::invalid_argument("Invalid input file size");

	// Dart writes to the snapshot during initialization; keep those writes private.
	Handle section(CreateFileMappingA(input.get(), nullptr, PAGE_WRITECOPY, 0, 0, nullptr), CloseHandle);
	if (!section)
		throw std::system_error(GetLastError(), std::system_category(), "CreateFileMapping");
	const auto size = static_cast<size_t>(length.QuadPart);
	void* view = MapViewOfFile(section.get(), FILE_MAP_COPY, 0, 0, size);
	if (!view)
		throw std::system_error(GetLastError(), std::system_category(), "MapViewOfFile");
	return LibAppInfo::Mapping(view, LibAppInfo::Unmap{ size });
}
#else
void LibAppInfo::Unmap::operator()(void* address) const noexcept
{
	munmap(address, size);
}

static LibAppInfo::Mapping load_map_file(const char* path)
{
	const int fd = open(path, O_RDONLY);
	if (fd == -1)
		throw std::system_error(errno, std::generic_category(), "open");
	struct stat st;
	if (fstat(fd, &st) == -1) {
		const int error = errno;
		close(fd);
		throw std::system_error(error, std::generic_category(), "fstat");
	}
	if (!S_ISREG(st.st_mode) || st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > SIZE_MAX) {
		close(fd);
		throw std::invalid_argument("Expected a non-empty, mappable input file");
	}
	const auto size = static_cast<size_t>(st.st_size);
	void* view = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	const int error = errno;
	close(fd);
	if (view == MAP_FAILED)
		throw std::system_error(error, std::generic_category(), "mmap");
	return LibAppInfo::Mapping(view, LibAppInfo::Unmap{ size });
}
#endif

namespace {
// ELF64 on-disk layout (System V ABI), independent of the Dart SDK's host types.
struct FileHeader {
	uint8_t ident[16];
	uint16_t type, machine;
	uint32_t version;
	uint64_t entry, phoff, shoff;
	uint32_t flags;
	uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct ProgramHeader64 {
	uint32_t type, flags;
	uint64_t offset, vaddr, paddr, filesz, memsz, align;
};
struct Section64 {
	uint32_t name, type;
	uint64_t flags, addr, offset, size;
	uint32_t link, info;
	uint64_t addralign, entsize;
};
struct Symbol64 {
	uint32_t name;
	uint8_t info, other;
	uint16_t shndx;
	uint64_t value, size;
};
static_assert(sizeof(FileHeader) == 64 && sizeof(ProgramHeader64) == 56);
static_assert(sizeof(Section64) == 64 && sizeof(Symbol64) == 24);

struct ElfView {
	const uint8_t* data;
	size_t size;

	const uint8_t* bytes(uint64_t offset, uint64_t length) const
	{
		if (offset > size || length > size - offset)
			throw std::invalid_argument("ELF: File range outside mapping");
		return data + offset;
	}

	template<class T>
	T read(uint64_t offset) const
	{
		T value;
		std::memcpy(&value, bytes(offset, sizeof(value)), sizeof(value));
		return value;
	}

	const uint8_t* snapshot(const FileHeader& hdr, const Symbol64& symbol) const
	{
		for (uint16_t i = 0; i < hdr.phnum; ++i) {
			const auto segment = read<ProgramHeader64>(hdr.phoff + i * sizeof(ProgramHeader64));
			if (segment.type != 1 /* PT_LOAD */ || symbol.value < segment.vaddr)
				continue;
			// Only the file-backed part of each segment has a file offset.
			const auto delta = symbol.value - segment.vaddr;
			if (delta >= segment.filesz)
				continue;
			if (segment.filesz > segment.memsz || symbol.size > segment.filesz - delta)
				throw std::invalid_argument("ELF: Snapshot exceeds load segment");
			return bytes(segment.offset, segment.filesz) + delta;
		}
		throw std::invalid_argument("ELF: Snapshot not in a file-backed PT_LOAD segment");
	}
};
} // namespace

void ElfHelper::findSnapshots(LibAppInfo& info)
{
	using namespace dart::elf;
	const ElfView elf{ static_cast<const uint8_t*>(info.lib), info.mapped_size };
	const auto hdr = elf.read<FileHeader>(0);
	if (std::memcmp(hdr.ident, "\x7f" "ELF", 4) != 0)
		throw std::invalid_argument("ELF: Invalid magic header");
	if (hdr.ident[4] != ELFCLASS64 || hdr.ident[5] != 1)
		throw std::invalid_argument("ELF: Expected little-endian ELF64");
	if (hdr.phentsize != sizeof(ProgramHeader64) || !hdr.phnum)
		throw std::invalid_argument("ELF: Invalid program header table");
	if (hdr.shentsize != sizeof(Section64) || !hdr.shnum)
		throw std::invalid_argument("ELF: Invalid section header table");
	elf.bytes(hdr.phoff, hdr.phnum * sizeof(ProgramHeader64));
	elf.bytes(hdr.shoff, hdr.shnum * sizeof(Section64));

	for (uint16_t i = 0; i < hdr.shnum; ++i) {
		const auto syms = elf.read<Section64>(hdr.shoff + i * sizeof(Section64));
		if (syms.type != static_cast<uint32_t>(SectionHeaderType::SHT_DYNSYM))
			continue;
		if (syms.entsize != sizeof(Symbol64) || syms.size % sizeof(Symbol64) || syms.link >= hdr.shnum)
			throw std::invalid_argument("ELF: Invalid DYNSYM section");
		elf.bytes(syms.offset, syms.size);
		// sh_link identifies this symbol table's string table, even if others contain the same names.
		const auto strings = elf.read<Section64>(hdr.shoff + syms.link * sizeof(Section64));
		if (strings.type != static_cast<uint32_t>(SectionHeaderType::SHT_STRTAB))
			throw std::invalid_argument("ELF: Invalid DYNSYM string table");
		const auto* names = reinterpret_cast<const char*>(elf.bytes(strings.offset, strings.size));
		if (!strings.size || names[strings.size - 1] != '\0')
			throw std::invalid_argument("ELF: Invalid string table terminator");
		for (uint64_t offset = 0; offset < syms.size; offset += sizeof(Symbol64)) {
			const auto symbol = elf.read<Symbol64>(syms.offset + offset);
			if (!symbol.shndx) // SHN_UNDEF
				continue;
			if (symbol.name >= strings.size)
				throw std::invalid_argument("ELF: Invalid symbol name offset");
			const std::string_view name(names + symbol.name);
			if (name == kVmSnapshotDataAsmSymbol)
				info.vm_snapshot_data = elf.snapshot(hdr, symbol);
			else if (name == kVmSnapshotInstructionsAsmSymbol)
				info.vm_snapshot_instructions = elf.snapshot(hdr, symbol);
			else if (name == kIsolateSnapshotDataAsmSymbol)
				info.isolate_snapshot_data = elf.snapshot(hdr, symbol);
			else if (name == kIsolateSnapshotInstructionsAsmSymbol)
				info.isolate_snapshot_instructions = elf.snapshot(hdr, symbol);
		}
	}

	if (!info.vm_snapshot_data)
		throw std::invalid_argument("ELF: Cannot find Dart VM Snapshot Data");
	if (!info.vm_snapshot_instructions)
		throw std::invalid_argument("ELF: Cannot find Dart VM Snapshot Instructions");
	if (!info.isolate_snapshot_data)
		throw std::invalid_argument("ELF: Cannot find Dart Isolate Snapshot Data");
	if (!info.isolate_snapshot_instructions)
		throw std::invalid_argument("ELF: Cannot find Dart Isolate Snapshot Instructions");
}

LibAppInfo ElfHelper::MapLibAppSo(const char* path)
{
	LibAppInfo info{ load_map_file(path) };
	findSnapshots(info);
	return info;
}
