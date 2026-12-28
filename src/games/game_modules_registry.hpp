#pragma once
#include "sfos/sfos_module.hpp"
#include "sfdm/sfdm_module.hpp"
#include "sfco/sfco_module.hpp"
#include "sfls/sfls_module.hpp"
#include "socom2/socom2_module.hpp"
#include "killzone/killzone_module.hpp"
#include "tmho/tmho_module.hpp"
#include "rcuya/rcuya_module.hpp"
#ifdef OPENMEDIUS_UMBRELLANET
#include <umbrellanet/openmedius_adapter.hpp>
#endif

namespace omega::online::games {

inline ServerConfig::GameModuleConfig make_reobf1_fallback() {
    ServerConfig::GameModuleConfig m;
    m.id = "reobf1";
    m.name = "Resident Evil Outbreak";
    m.platform_family = "PS2 / Cross-Play";
    m.status = "online";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {51936, 2};
    m.regions_label = "NTSC-U/C (SLUS-20765 · 51936) · NTSC-J (SLPM-65428 · 00000002)";
    m.supported_fields = "status,server_region,town,area,room_name,scenario,difficulty,friendly_fire,"
                         "nightmare,infinity,max_agents,agents_count,host,players_only,roster,game_region,password,runtime,end_reason";
    return m;
}

inline ServerConfig::GameModuleConfig make_reobf2_fallback() {
    ServerConfig::GameModuleConfig m;
    m.id = "reobf2";
    m.name = "Resident Evil Outbreak File #2";
    m.platform_family = "PS2 / Cross-Play";
    m.status = "online";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {51737, 51955, 10};
    m.regions_label = "NTSC-U/C (SLUS-20984 · 51737) · PAL (SLES-53319 · 51955) · NTSC-J (SLPM-65692 · 00000010)";
    m.supported_fields = "status,server_region,town,area,room_name,scenario,difficulty,friendly_fire,"
                         "nightmare,infinity,max_agents,agents_count,host,players_only,roster,game_region,password,runtime,end_reason";
    return m;
}

inline std::vector<ServerConfig::GameModuleConfig> builtin_game_modules() {
    return {
        make_sfos_module(),
        make_sfdm_module(),
        make_sfco_module(),
        make_sfls_module(),
        make_socom2_module(),
        make_killzone_module(),
        make_tmho_module(),
        make_rcuya_module(),
#ifdef OPENMEDIUS_UMBRELLANET
        umbrellanet::openmedius::make_reobf1_module<ServerConfig::GameModuleConfig>(),
        umbrellanet::openmedius::make_reobf2_module<ServerConfig::GameModuleConfig>(),
#else
        make_reobf1_fallback(),
        make_reobf2_fallback(),
#endif
    };
}

}  // namespace omega::online::games
