// sentinelle-watchd : surveillant système de Sentinelle OS (C++17, sans dépendance externe).
//
// Il surveille en continu :
//   - la mémoire (MemAvailable)           -> alerte « Mémoire presque saturée »
//   - l'espace disque de / et des volumes -> alerte « Espace disque faible »
//   - les processus bloqués (état D > 30 s) -> alerte « Une application ne répond plus »
//   - la température (thermal_zone*)      -> alerte « Température élevée »
// et envoie chaque alerte au shell en JSON via la FIFO /run/sentinelle-notify (affichée comme notification
// façon Windows). Chaque alerte n'est répétée qu'après un délai, pour ne pas spammer.
#include <sys/statvfs.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <dirent.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
volatile sig_atomic_t g_stop = 0;

const char *kFifo = "/run/sentinelle-notify";
const char *kLog = "/var/log/sentinelle-watchd.log";

void on_signal(int) { g_stop = 1; }

std::string json_escape(const std::string &in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof buf, "\\u%04x", c);
                out += buf;
            } else {
                out += static_cast<char>(c);
            }
        }
    }
    return out;
}

void log_line(const std::string &text) {
    std::ofstream log(kLog, std::ios::app);
    if (log) {
        std::time_t now = std::time(nullptr);
        char stamp[32];
        std::strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", std::localtime(&now));
        log << stamp << ' ' << text << '\n';
    }
}

// Écrit sans jamais bloquer : si personne ne lit la FIFO, l'ouverture non bloquante échoue et on ignore.
bool notify(const std::string &summary, const std::string &body, int timeout_ms = 8000) {
    int fd = ::open(kFifo, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    std::ostringstream msg;
    msg << "{\"app\":\"Sentinelle\",\"summary\":\"" << json_escape(summary) << "\",\"body\":\"" << json_escape(body)
        << "\",\"timeout\":" << timeout_ms << "}\n";
    const std::string text = msg.str();
    ssize_t written = ::write(fd, text.data(), text.size());
    ::close(fd);
    return written == static_cast<ssize_t>(text.size());
}

// Anti-spam : une même alerte ne repart qu'après `cooldown` secondes.
class Throttle {
public:
    bool allow(const std::string &key, int cooldown_s) {
        auto now = Clock::now();
        auto it = last_.find(key);
        if (it != last_.end() && now - it->second < std::chrono::seconds(cooldown_s)) return false;
        last_[key] = now;
        return true;
    }

private:
    std::map<std::string, Clock::time_point> last_;
};

struct MemInfo {
    long long total_kb = 0;
    long long available_kb = 0;
};

bool read_meminfo(MemInfo &out) {
    std::ifstream in("/proc/meminfo");
    if (!in) return false;
    std::string key;
    long long value;
    std::string unit;
    int found = 0;
    while (in >> key >> value) {
        std::getline(in, unit);
        if (key == "MemTotal:") { out.total_kb = value; ++found; }
        else if (key == "MemAvailable:") { out.available_kb = value; ++found; }
        if (found == 2) return out.total_kb > 0;
    }
    return false;
}

struct ProcState {
    int pid;
    char state;
    std::string name;
};

bool read_proc(int pid, ProcState &out) {
    std::ifstream in("/proc/" + std::to_string(pid) + "/stat");
    if (!in) return false;
    std::string line;
    std::getline(in, line);
    auto open = line.find('(');
    auto close = line.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close + 2 >= line.size()) return false;
    out.pid = pid;
    out.name = line.substr(open + 1, close - open - 1);
    out.state = line[close + 2];
    return true;
}

std::vector<int> list_pids() {
    std::vector<int> pids;
    DIR *dir = ::opendir("/proc");
    if (!dir) return pids;
    while (dirent *entry = ::readdir(dir)) {
        char *end = nullptr;
        long value = std::strtol(entry->d_name, &end, 10);
        if (*end == '\0' && value > 1) pids.push_back(static_cast<int>(value));
    }
    ::closedir(dir);
    return pids;
}

std::vector<std::string> mounted_paths() {
    std::vector<std::string> paths{"/"};
    std::ifstream in("/proc/mounts");
    std::string dev, mp, fs, rest;
    while (in >> dev >> mp >> fs) {
        std::getline(in, rest);
        if (mp.rfind("/run/media/", 0) == 0) paths.push_back(mp);
    }
    return paths;
}

double max_temperature_c() {
    double best = -1;
    for (int i = 0; i < 16; ++i) {
        std::ifstream in("/sys/class/thermal/thermal_zone" + std::to_string(i) + "/temp");
        long milli;
        if (in >> milli) best = std::max(best, milli / 1000.0);
    }
    return best;
}

}  // namespace

int main(int argc, char **argv) {
    const bool once = argc > 1 && std::strcmp(argv[1], "--once") == 0;
    struct sigaction sa;
    std::memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);
    ::signal(SIGPIPE, SIG_IGN);

    Throttle throttle;
    std::map<int, int> stuck_seconds;  // pid -> secondes consécutives en état D
    log_line("démarrage");

    while (!g_stop) {
        MemInfo mem;
        if (read_meminfo(mem)) {
            const double free_pct = 100.0 * mem.available_kb / mem.total_kb;
            if (free_pct < 8.0 && throttle.allow("mem", 300)) {
                char body[160];
                std::snprintf(body, sizeof body, "Il reste %.0f %% de mémoire disponible. Ferme des applications pour éviter un ralentissement.", free_pct);
                notify("Mémoire presque saturée", body);
                log_line(std::string("alerte mémoire : ") + body);
            }
        }

        for (const auto &path : mounted_paths()) {
            struct statvfs st;
            if (::statvfs(path.c_str(), &st) != 0 || st.f_blocks == 0) continue;
            const double free_pct = 100.0 * st.f_bavail / st.f_blocks;
            if (free_pct < 5.0 && throttle.allow("disk:" + path, 900)) {
                notify("Espace disque faible", path + " : moins de 5 % d'espace libre.");
                log_line("alerte disque " + path);
            }
        }

        const double temp = max_temperature_c();
        if (temp >= 90.0 && throttle.allow("temp", 300)) {
            char body[96];
            std::snprintf(body, sizeof body, "%.0f °C : l'ordinateur chauffe, vérifie la ventilation.", temp);
            notify("Température élevée", body);
            log_line(std::string("alerte température : ") + body);
        }

        std::map<int, int> next;
        for (int pid : list_pids()) {
            ProcState proc;
            if (!read_proc(pid, proc) || proc.state != 'D') continue;
            next[pid] = stuck_seconds.count(pid) ? stuck_seconds[pid] + 5 : 5;
            if (next[pid] >= 30 && throttle.allow("hang:" + std::to_string(pid), 600)) {
                notify("Une application ne répond plus", proc.name + " (PID " + std::to_string(pid) + ") est bloquée sur une opération disque ou réseau.");
                log_line("processus bloqué " + proc.name + " pid=" + std::to_string(pid));
            }
        }
        stuck_seconds.swap(next);

        if (once) break;
        for (int i = 0; i < 5 && !g_stop; ++i) std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    log_line("arrêt");
    return 0;
}
