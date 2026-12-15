// (c) 00nx (forked from @xaitax)
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

#pragma once

#include "../core/common.hpp"
#include "pipe_client.hpp"
#include "../../libs/sqlite/sqlite3.h"
#include <vector>
#include <string>

namespace Payload {

    class DataExtractor {
    public:
        DataExtractor(PipeClient& pipe, const std::vector<uint8_t>& key, const std::filesystem::path& outputBase,
                      bool jsonOutput, bool txtOutput);

        void ProcessProfile(const std::filesystem::path& profilePath, const std::string& browserName);

    private:
        sqlite3* OpenDatabase(const std::filesystem::path& dbPath);

        sqlite3* OpenDatabaseWithHandleDuplication(const std::filesystem::path& dbPath);

        void CleanupTempFiles();

        void ExtractCookies(sqlite3* db, const std::filesystem::path& outBase);
        void ExtractPasswords(sqlite3* db, const std::filesystem::path& outBase);
        void ExtractCards(sqlite3* db, const std::filesystem::path& outBase);
        void ExtractIBANs(sqlite3* db, const std::filesystem::path& outBase);
        void ExtractTokens(sqlite3* db, const std::filesystem::path& outBase);
        void ExtractAutofill(sqlite3* db, const std::filesystem::path& outBase);
        void ExtractHistory(sqlite3* db, const std::filesystem::path& outBase);

        void WriteText(const std::filesystem::path& outBase, const std::vector<std::string>& entries);
        void WriteJson(const std::filesystem::path& outBase, const std::vector<std::string>& entries);

        std::string EscapeJson(const std::string& s);

        PipeClient& m_pipe;
        std::vector<uint8_t> m_key;
        std::filesystem::path m_outputBase;
        bool m_json;
        bool m_txt;

        std::vector<std::filesystem::path> m_tempFiles;
    };

}
