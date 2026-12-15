// (c) 00nx (forked from @xaitax)
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

#pragma once

#include <Windows.h>
#include <iostream>
#include <string>
#include <iomanip>
#include <vector>
#include "version.hpp"

namespace Core {

    class Console {
    public:
        explicit Console(bool verbose) : m_verbose(verbose) {
            m_hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
            CONSOLE_SCREEN_BUFFER_INFO csbi;
            GetConsoleScreenBufferInfo(m_hConsole, &csbi);
            m_origAttrs = csbi.wAttributes;
            SetConsoleOutputCP(CP_UTF8);
        }

        ~Console() {
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        // ---------------------------------------------------------------- tags

        void Info(const std::string& msg) const {
            Tag("[i]", msg, FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        }

        void Success(const std::string& msg) const {
            Tag("[+]", msg, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        }

        void Error(const std::string& msg) const {
            Tag("[-]", msg, FOREGROUND_RED | FOREGROUND_INTENSITY);
        }

        void Warn(const std::string& msg) const {
            Tag("[!]", msg, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        }

        // Always-visible stage marker
        void Status(const std::string& msg) const {
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_BLUE | FOREGROUND_GREEN);
            std::cout << "  > ";
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
            std::cout << msg << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        // Verbose-only detail line
        void Debug(const std::string& msg) const {
            if (!m_verbose) return;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << "    . " << msg << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        // ------------------------------------------------------------- layout

        void Rule() const {
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << "  " << std::string(60, '-') << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        void BrowserHeader(const std::string& name, const std::string& version = "") const {
            std::cout << std::endl;
            Rule();
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << "  " << name;
            if (!version.empty()) {
                SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
                std::cout << "  " << version;
            }
            std::cout << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        void ProfileHeader(const std::string& name) const {
            std::cout << std::endl;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << "  [profile] ";
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
            std::cout << name << std::endl;
        }

        // ------------------------------------------------------------- status

        void NoAbeWarning(const std::string& msg) const {
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << "  [!] " << msg << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        void KeyDecrypted(const std::string& keyHex) const {
            std::cout << std::endl;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << "  [key] App-Bound Encryption key" << std::endl;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << "        " << keyHex << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        void AsterKeyDecrypted(const std::string& keyHex) const {
            std::cout << std::endl;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << "  [key] Copilot App-Bound Encryption key" << std::endl;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << "        " << keyHex << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        // Verbose key/value row (only shown in verbose mode)
        void DataRow(const std::string& key, const std::string& value) const {
            if (!m_verbose) return;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << "        " << std::left << std::setw(16) << key << value << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        // Extraction result row (always shown)
        void ExtractionResult(const std::string& type, int count, int total = -1) const {
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << "      " << std::left << std::setw(18) << type;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << std::right << count;
            if (total > 0 && total != count) {
                SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
                std::cout << " / " << total;
            }
            std::cout << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        void Summary(int cookies, int passwords, int cards, int ibans, int tokens,
                     int autofill, int history, int profiles, const std::string& outputPath) const {
            std::cout << std::endl;

            std::vector<std::string> parts;
            if (cookies > 0) parts.push_back(std::to_string(cookies) + " cookies");
            if (passwords > 0) parts.push_back(std::to_string(passwords) + " passwords");
            if (cards > 0) parts.push_back(std::to_string(cards) + " cards");
            if (ibans > 0) parts.push_back(std::to_string(ibans) + " IBANs");
            if (tokens > 0) parts.push_back(std::to_string(tokens) + " tokens");
            if (autofill > 0) parts.push_back(std::to_string(autofill) + " autofill");
            if (history > 0) parts.push_back(std::to_string(history) + " history");

            SetConsoleTextAttribute(m_hConsole, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << "  [+] Done: ";
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
            for (size_t i = 0; i < parts.size(); ++i) {
                std::cout << parts[i];
                if (i < parts.size() - 1) std::cout << ", ";
            }
            std::cout << " (" << profiles << " profile" << (profiles != 1 ? "s" : "") << ")" << std::endl;

            SetConsoleTextAttribute(m_hConsole, FOREGROUND_BLUE | FOREGROUND_GREEN);
            std::cout << "      Output: ";
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << outputPath << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        // ------------------------------------------------------------- banner

        void Banner() const {
static const char* chromeArt[] = {
    R"(   ____ _   _ ____   ___  __  __ _____ )",
    R"(  / ___| | | |  _ \ / _ \|  \/  | ____|)",
    R"( | |   | |_| | |_) | | | | |\/| |  _|  )",
    R"( | |___|  _  |  _ <| |_| | |  | | |___ )",
    R"(  \____|_| |_|_| \_\\___/|_|  |_|_____|)"
};
            static const char* unlockerArt[] = {
                R"( _   _ _   _ _     ___   ____ _  _______ ____  )",
                R"(| | | | \ | | |   / _ \ / ___| |/ / ____|  _ \ )",
                R"(| | | |  \| | |  | | | | |   | ' /|  _| | |_) |)",
                R"(| |_| | |\  | |__| |_| | |___| . \| |___|  _ < )",
                R"( \___/|_| \_|_____\___/ \____|_|\_\_____|_| \_\)"
            };

            std::cout << std::endl;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_BLUE | FOREGROUND_INTENSITY);
            for (size_t i = 0; i < 5; ++i) {
                std::cout << "  " << std::left << std::setw(42) << chromeArt[i] << unlockerArt[i] << std::endl;
            }
            std::cout << std::endl;

            SetConsoleTextAttribute(m_hConsole, FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            std::cout << "  " << Core::BUILD_TAG;
            SetConsoleTextAttribute(m_hConsole, FOREGROUND_INTENSITY);
            std::cout << "  " << Core::APP_NAME << std::endl;

            SetConsoleTextAttribute(m_hConsole, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
            std::cout << "  " << Core::TAGLINE << "  |  x64 / ARM64" << std::endl;
            std::cout << "  by " << Core::AUTHOR << " (forked from " << Core::FORKED_FROM << ")" << std::endl;
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
        }

        bool IsVerbose() const { return m_verbose; }

    private:
        void Tag(const std::string& tag, const std::string& msg, WORD color) const {
            SetConsoleTextAttribute(m_hConsole, color);
            std::cout << "  " << tag << " ";
            SetConsoleTextAttribute(m_hConsole, m_origAttrs);
            std::cout << msg << std::endl;
        }

        HANDLE m_hConsole;
        WORD m_origAttrs;
        bool m_verbose;
    };

}
