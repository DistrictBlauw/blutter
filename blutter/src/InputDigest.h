#pragma once
#include <cstdint>
#include <format>
#include <stdexcept>
#include <string>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/sha.h>
#endif

// Hash the original mapping before the VM modifies its private copy.
inline std::string InputSha256(const void* data, size_t size)
{
	unsigned char digest[32];
#ifdef _WIN32
	BCRYPT_ALG_HANDLE alg = nullptr;
	BCRYPT_HASH_HANDLE hash = nullptr;
	if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
		throw std::runtime_error("Cannot open SHA-256 provider");
	auto status = BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0);
	auto ptr = static_cast<const unsigned char*>(data);
	while (status >= 0 && size) {
		const auto n = static_cast<ULONG>(size > UINT32_MAX ? UINT32_MAX : size);
		status = BCryptHashData(hash, const_cast<PUCHAR>(ptr), n, 0);
		ptr += n;
		size -= n;
	}
	if (status >= 0)
		status = BCryptFinishHash(hash, digest, sizeof(digest), 0);
	if (hash)
		BCryptDestroyHash(hash);
	BCryptCloseAlgorithmProvider(alg, 0);
	if (status < 0)
		throw std::runtime_error("Cannot hash input file");
#elif defined(__APPLE__)
	CC_SHA256_CTX ctx;
	CC_SHA256_Init(&ctx);
	auto ptr = static_cast<const unsigned char*>(data);
	while (size) {
		const auto n = static_cast<CC_LONG>(size > UINT32_MAX ? UINT32_MAX : size);
		CC_SHA256_Update(&ctx, ptr, n);
		ptr += n;
		size -= n;
	}
	CC_SHA256_Final(digest, &ctx);
#else
	if (!SHA256(static_cast<const unsigned char*>(data), size, digest))
		throw std::runtime_error("Cannot hash input file");
#endif
	std::string result;
	for (auto byte : digest)
		result += std::format("{:02x}", byte);
	return result;
}
