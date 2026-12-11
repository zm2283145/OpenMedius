#pragma once
#include "online_server.hpp"

namespace omega::online::games {

inline ServerConfig::GameModuleConfig make_tmho_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "tmho";
    m.name = "Twisted Metal: Head-On";
    m.platform_family = "PS2 / PSP";
    m.status = "maintenance";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {10694};
    m.regions_label = "NTSC/PAL (10694)";
    m.cover_url = "";
    m.supported_fields = "status,server_region,max_agents,runtime,roster,mission,game_region,agents_count,host,players_only,room_name,world_id,password,end_reason";
    return m;
}

}  // namespace omega::online::games
