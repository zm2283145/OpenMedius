#pragma once
#include "online_server.hpp"

namespace omega::online::games {

inline constexpr std::int32_t kRcuyaNtscAppId = 10684;
inline constexpr std::int32_t kRcuyaPalAppId = 10683;

inline ServerConfig::GameModuleConfig make_rcuya_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "rcuya";
    m.name = "Ratchet & Clank: Up Your Arsenal";
    m.platform_family = "PS2";
    m.status = "maintenance";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {kRcuyaNtscAppId, kRcuyaPalAppId};
    m.regions_label = "NTSC-U (10684), PAL (10683)";
    m.cover_url = "";
    m.supported_fields = "status,game_mode,city,max_agents,time_limit,platform,runtime,weapons,rules,roster,mission,score_limit,vehicles,friendly_fire,nodes,game_region,agents_count,host,players_only,room_name,world_id,password,end_reason";
    return m;
}

}  // namespace omega::online::games
