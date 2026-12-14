#include "UserMemoryReader.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <new>

static void HexDump(UINT64 baseAddr, const UINT8* data, UINT64 size)
{
    const int BYTES_PER_LINE = 16;

    for (UINT64 offset = 0; offset < size; offset += BYTES_PER_LINE) {
        printf("  %016llX  ", static_cast<unsigned long long>(baseAddr + offset));

        for (int i = 0; i < BYTES_PER_LINE; i++) {
            if (offset + i < size) {
                printf("%02X ", data[offset + i]);
            } else {
                printf("   ");
            }
            if (i == 7) {
                printf(" ");
            }
        }

        printf(" |");
        for (int i = 0; i < BYTES_PER_LINE; i++) {
            if (offset + i < size) {
                UINT8 ch = data[offset + i];
                printf("%c", (ch >= 0x20 && ch <= 0x7E) ? static_cast<char>(ch) : '.');
            } else {
                printf(" ");
            }
        }
        printf("|\n");
    }
}

static void PrintUsage(const char* progName)
{
    printf("USAGE:\n");
    printf("  %s [OPTIONS]\n\n", progName);
    printf("OPTIONS:\n");
    printf("  --ping                    Test driver connection and get version\n");
    printf("  --process-info --pid <N>  Get CR3 and EPROCESS for process <N>\n");
    printf("  --staging-info            Query staging buffer capacity and status\n");
    printf("  --pid <PID>               Target process ID (decimal)\n");
    printf("  --address <VA>            Virtual address to read (hex or decimal)\n");
    printf("  --size <SIZE>             Number of bytes to read (default 256)\n");
    printf("  --dump                    Use staging buffer for bulk read (up to 64MB)\n");
    printf("  --dump-file <PATH>        Write raw dump to file instead of hex output\n");
    printf("  --full-dump               Dynamic full dump & IAT/section rebuild of process main PE module\n");
    printf("  --all-regions             Sweep & dump all committed readable memory regions sequentially\n");
    printf("  --write-value <HEX>       Write hex bytes to --address (e.g. DEADBEEF or 90 90 90)\n");
    printf("  --write-file <PATH>       Write file contents to --address\n");
    printf("  --help                    Show this help message\n");
}

static bool ParseUint64(const char* str, UINT64* val)
{
    if (!str || !val) return false;
    if (strstr(str, ".exe") != nullptr || strstr(str, ".sys") != nullptr || strstr(str, ".dll") != nullptr) {
        *val = 0;
        return true;
    }
    char* end = nullptr;
    *val = strtoull(str, &end, 0);
    return (end != str && *end == '\0');
}

static bool ParseUint32(const char* str, UINT32* val)
{
    UINT64 tmp;
    if (!ParseUint64(str, &tmp)) return false;
    if (tmp > 0xFFFFFFFF) return false;
    *val = static_cast<UINT32>(tmp);
    return true;
}

static int DoPing(EfiMemoryReader& reader)
{
    UINT32 version = 0;
    if (!reader.Ping(&version)) return 2;
    printf("%u.%u\n", (version >> 16) & 0xFFFF, version & 0xFFFF);
    return 0;
}

static int DoStagingInfo(EfiMemoryReader& reader)
{
    STAGING_INFO info = {};
    if (!reader.GetStagingInfo(&info)) return 2;
    printf("%llu,%llu,%d\n", 
           static_cast<unsigned long long>(info.BufferCapacity),
           static_cast<unsigned long long>(info.DataSize),
           info.Valid ? 1 : 0);
    return 0;
}

static int DoProcessInfo(EfiMemoryReader& reader, UINT32 pid)
{
    UINT64 cr3 = 0;
    UINT64 eprocessAddr = 0;
    if (!reader.GetProcessBase(pid, &cr3, &eprocessAddr)) return 2;
    printf("%016llX,%016llX\n",
           static_cast<unsigned long long>(cr3),
           static_cast<unsigned long long>(eprocessAddr));
    return 0;
}

static int DoReadMemory(EfiMemoryReader& reader, UINT32 pid, UINT64 address, UINT64 size)
{
    UINT8* buffer = new (std::nothrow) UINT8[EFIMEM_MAX_READ_SIZE];
    if (!buffer) return 2;
    memset(buffer, 0, EFIMEM_MAX_READ_SIZE);

    UINT64 bytesRead = 0;
    if (!reader.ReadProcessMemory(pid, address, size, buffer, &bytesRead)) {
        delete[] buffer;
        return 2;
    }

    HexDump(address, buffer, bytesRead);
    
    delete[] buffer;
    return 0;
}

static int DoDumpMemory(EfiMemoryReader& reader, UINT32 pid, UINT64 address, UINT64 size, const char* dumpFilePath)
{
    UINT8* buffer = new (std::nothrow) UINT8[static_cast<size_t>(size)];
    if (!buffer) return 2;
    memset(buffer, 0, static_cast<size_t>(size));

    UINT64 bytesRead = 0;
    if (!reader.ReadProcessMemoryLarge(pid, address, size, buffer, &bytesRead)) {
        delete[] buffer;
        return 2;
    }

    if (dumpFilePath != nullptr) {
        std::vector<uint8_t> rebuiltBytes;
        if (reader.RebuildDumpWithIat(pid, buffer, bytesRead, rebuiltBytes)) {
            FILE* fp = fopen(dumpFilePath, "wb");
            if (fp) {
                fwrite(rebuiltBytes.data(), 1, rebuiltBytes.size(), fp);
                fclose(fp);
            }
        } else {
            FILE* fp = fopen(dumpFilePath, "wb");
            if (fp) {
                fwrite(buffer, 1, static_cast<size_t>(bytesRead), fp);
                fclose(fp);
            }
        }
    } else {
        UINT64 displaySize = bytesRead;
        if (displaySize > 16384) {
            displaySize = 16384;
        }
        HexDump(address, buffer, displaySize);
    }

    delete[] buffer;
    return 0;
}

static bool ParseHexBytes(const char* hexStr, std::vector<UINT8>& outBytes)
{
    outBytes.clear();
    const char* p = hexStr;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '-' || *p == ',') p++;
        if (*p == '\0') break;
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
        if (!isxdigit((unsigned char)*p)) return false;
        char hexByte[3] = { *p, '\0', '\0' };
        p++;
        if (isxdigit((unsigned char)*p)) {
            hexByte[1] = *p;
            p++;
        }
        unsigned long val = strtoul(hexByte, nullptr, 16);
        outBytes.push_back(static_cast<UINT8>(val));
    }
    return !outBytes.empty();
}

static int DoWriteMemory(EfiMemoryReader& reader, UINT32 pid, UINT64 va, const UINT8* data, UINT64 size)
{
    UINT64 bytesWritten = 0;
    if (!reader.WriteProcessMemory(pid, va, data, size, &bytesWritten)) return 2;
    return 0;
}

int main(int argc, char* argv[])
{
    bool ActionPing        = false;
    bool ActionProcInfo = false;
    bool ActionStageInfo = false;
    bool ActionFullDump    = false;
    bool ActionAllRegions  = false;
    bool ActionDump        = false;
    bool ActionHelp        = false;
    bool HasTargetPid        = false;
    bool HasTargetAddress    = false;
    bool HasTargetSize       = false;
    UINT32 TargetPid         = 0;
    const char* AddressRawStr = nullptr;
    UINT64 TargetAddress     = 0;
    UINT64 TargetReadSize    = 256;
    const char* OutDumpFile = nullptr;
    const char* InWriteValStr = nullptr;
    const char* InWriteFile = nullptr;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            ActionHelp = true;
        }
        else if (strcmp(argv[i], "--ping") == 0) ActionPing = true;
        else if (strcmp(argv[i], "--process-info") == 0) ActionProcInfo = true;
        else if (strcmp(argv[i], "--staging-info") == 0) ActionStageInfo = true;
        else if (strcmp(argv[i], "--full-dump") == 0) ActionFullDump = true;
        else if (strcmp(argv[i], "--all-regions") == 0) ActionAllRegions = true;
        else if (strcmp(argv[i], "--dump") == 0) ActionDump = true;
        else if (strcmp(argv[i], "--dump-file") == 0) {
            if (i + 1 >= argc) return 1;
            OutDumpFile = argv[++i];
            ActionDump = true;
        }
        else if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 >= argc) return 1;
            if (!ParseUint32(argv[++i], &TargetPid)) return 1;
            HasTargetPid = true;
        }
        else if (strcmp(argv[i], "--address") == 0) {
            if (i + 1 >= argc) return 1;
            AddressRawStr = argv[++i];
            if (!ParseUint64(AddressRawStr, &TargetAddress)) return 1;
            HasTargetAddress = true;
        }
        else if (strcmp(argv[i], "--size") == 0) {
            if (i + 1 >= argc) return 1;
            if (!ParseUint64(argv[++i], &TargetReadSize)) return 1;
            HasTargetSize = true;
        }
        else if (strcmp(argv[i], "--write-value") == 0) {
            if (i + 1 >= argc) return 1;
            InWriteValStr = argv[++i];
        }
        else if (strcmp(argv[i], "--write-file") == 0) {
            if (i + 1 >= argc) return 1;
            InWriteFile = argv[++i];
        }
        else {
            PrintUsage(argv[0]);
            return 1;
        }
    }

    if (ActionHelp || argc < 2) {
        PrintUsage(argv[0]);
        return 0;
    }

    bool ActionWrite = (InWriteValStr != nullptr || InWriteFile != nullptr);

    if (!ActionPing && !ActionProcInfo && !ActionStageInfo && !HasTargetAddress && !ActionFullDump && !ActionAllRegions && !ActionWrite) {
        PrintUsage(argv[0]);
        return 1;
    }

    if (ActionFullDump && (!HasTargetPid || !OutDumpFile)) return 1;
    if (ActionAllRegions && (!HasTargetPid || !OutDumpFile)) return 1;
    if (HasTargetAddress && !HasTargetPid) return 1;
    if (ActionProcInfo && !HasTargetPid) return 1;

    if (HasTargetAddress) {
        if (ActionDump) {
            if (TargetReadSize > EFIMEM_MAX_STAGING_SIZE) TargetReadSize = EFIMEM_MAX_STAGING_SIZE;
        } else {
            if (TargetReadSize > EFIMEM_MAX_READ_SIZE) {
                ActionDump = true;
                if (TargetReadSize > EFIMEM_MAX_STAGING_SIZE) TargetReadSize = EFIMEM_MAX_STAGING_SIZE;
            }
        }
        if (TargetReadSize == 0) return 1;
    }

    if (ActionWrite && (!HasTargetPid || !HasTargetAddress)) return 1;

    EfiMemoryReader reader;
    if (!reader.Initialize()) return 1;

    if (HasTargetAddress && TargetAddress == 0 && AddressRawStr != nullptr) {
        if (!reader.GetKernelModuleBase(AddressRawStr, &TargetAddress)) return 1;
    }

    int exitCode = 0;

    if (ActionPing) {
        exitCode = DoPing(reader);
        if (exitCode != 0) return exitCode;
        if (!ActionProcInfo && !ActionStageInfo && !HasTargetAddress && !ActionFullDump && !ActionAllRegions) return 0;
    }

    if (ActionStageInfo) {
        exitCode = DoStagingInfo(reader);
        if (exitCode != 0) return exitCode;
        if (!ActionProcInfo && !HasTargetAddress && !ActionFullDump && !ActionAllRegions) return 0;
    }

    if (ActionProcInfo) {
        exitCode = DoProcessInfo(reader, TargetPid);
        if (exitCode != 0) return exitCode;
        if (!HasTargetAddress && !ActionFullDump && !ActionAllRegions) return 0;
    }

    if (HasTargetAddress) {
        if (ActionDump) exitCode = DoDumpMemory(reader, TargetPid, TargetAddress, TargetReadSize, OutDumpFile);
        else if (!ActionWrite) exitCode = DoReadMemory(reader, TargetPid, TargetAddress, TargetReadSize);
    }

    if (ActionFullDump) {
        bool success = reader.DumpAndRebuildProcess(TargetPid, OutDumpFile);
        exitCode = success ? 0 : 2;
    }

    if (ActionAllRegions) {
        bool success = reader.DumpAllProcessRegions(TargetPid, OutDumpFile);
        exitCode = success ? 0 : 2;
    }

    if (ActionWrite) {
        std::vector<UINT8> writeData;
        if (InWriteValStr) {
            if (!ParseHexBytes(InWriteValStr, writeData)) return 1;
        } else if (InWriteFile) {
            FILE* wf = fopen(InWriteFile, "rb");
            if (!wf) return 1;
            fseek(wf, 0, SEEK_END);
            long wfSize = ftell(wf);
            fseek(wf, 0, SEEK_SET);
            if (wfSize <= 0 || wfSize > EFIMEM_MAX_READ_SIZE) {
                fclose(wf);
                return 1;
            }
            writeData.resize(static_cast<size_t>(wfSize));
            fread(writeData.data(), 1, writeData.size(), wf);
            fclose(wf);
        }
        if (writeData.size() > EFIMEM_MAX_READ_SIZE) return 1;
        exitCode = DoWriteMemory(reader, TargetPid, TargetAddress, writeData.data(), static_cast<UINT64>(writeData.size()));
    }

    return exitCode;
}
