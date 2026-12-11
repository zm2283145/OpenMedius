#pragma once
#include "online_server.hpp"

#include <array>

namespace omega::online::games {

inline constexpr std::array<std::int32_t, 4> kSfosAppIds = {10411, 10414, 10412, 10794};

inline ServerConfig::GameModuleConfig make_sfos_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "sfos";
    m.name = "Syphon Filter: The Omega Strain";
    m.platform_family = "PS2 / Cross-Play";
    m.status = "online";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids.assign(kSfosAppIds.begin(), kSfosAppIds.end());
    m.regions_label = "NTSC-U/C (10411) · PAL (10414) · PAL Beta (10412) · KOR (10794)";
    m.cover_url = "https://images-ext-1.discordapp.net/external/-0jKlpw2qUpF8Yj4Q3j9h8bPPeFb9NFC5SchRZu4XjU/https/i.imgur.com/SMpqpLz.jpeg?format=webp&width=724&height=1024";
    m.supported_fields = "status,server_region,max_agents,par_time,filter,runtime,agency_cell,roster,mission,mission_location,game_region,agents_count,host,players_only,room_name,world_id,password,cheats,mod_policy,end_reason,host_kd,host_accuracy,host_combat,host_missions,match_deltas";
    return m;
}

}  // namespace omega::online::games
