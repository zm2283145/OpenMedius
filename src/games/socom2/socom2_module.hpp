#pragma once
#include "online_server.hpp"

namespace omega::online::games {

inline ServerConfig::GameModuleConfig make_socom2_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "socom2";
    m.name = "SOCOM II: U.S. Navy SEALs";
    m.platform_family = "PS2";
    m.status = "maintenance";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {10472, 10481, 10501, 10511, 10202, 10540};
    m.regions_label = "NTSC (10472) · PAL/AUS (10481) · JPN (10501) · KOR (10511)";
    m.cover_url = "";
    m.supported_fields = "status,server_region,max_agents,runtime,agency_cell,roster,mission,game_region,agents_count,host,players_only,room_name,world_id,password,end_reason,host_kd";
    return m;
}

}  // namespace omega::online::games
