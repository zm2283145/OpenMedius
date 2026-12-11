#pragma once
#include "online_server.hpp"

namespace omega::online::games {

inline ServerConfig::GameModuleConfig make_killzone_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "killzone";
    m.name = "Killzone";
    m.platform_family = "PS2";
    m.status = "maintenance";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {10724, 11054, 10442};
    m.regions_label = "NTSC/PAL (10724) · KOR (11054) · PAL Beta (10442)";
    m.cover_url = "";
    m.supported_fields = "status,server_region,max_agents,runtime,agency_cell,roster,mission,game_region,agents_count,host,players_only,room_name,world_id,password,end_reason";
    return m;
}

}  // namespace omega::online::games
