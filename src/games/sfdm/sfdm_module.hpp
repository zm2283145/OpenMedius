#pragma once
#include "online_server.hpp"

namespace omega::online::games {

inline ServerConfig::GameModuleConfig make_sfdm_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "sfdm";
    m.name = "Syphon Filter: Dark Mirror";
    m.platform_family = "PS2 / PSP";
    m.status = "maintenance";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {20214};
    m.regions_label = "NTSC (20214)";
    m.cover_url = "";
    m.supported_fields = "status,server_region,max_agents,runtime,agency_cell,roster,mission,game_region,agents_count,host,players_only,room_name,world_id,password,end_reason,host_kd";
    return m;
}

}  // namespace omega::online::games
