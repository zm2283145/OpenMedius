#pragma once
#include "online_server.hpp"

namespace omega::online::games {

inline constexpr std::int32_t kSfdmUs = 20214;

inline constexpr bool is_sfdm(std::int32_t app) {
    return app == kSfdmUs;
}

inline ServerConfig::GameModuleConfig make_sfdm_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "sfdm";
    m.name = "Syphon Filter: Dark Mirror";
    m.platform_family = "PSP";
    m.status = "online";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {kSfdmUs};
    m.regions_label = "US (20214)";
    m.cover_url = "";
    m.supported_fields = "status,server_region,max_agents,runtime,agency_cell,roster,mission,game_region,agents_count,host,players_only,room_name,world_id,password,end_reason,host_kd";
    return m;
}

}  // namespace omega::online::games
