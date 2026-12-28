#pragma once
#include "online_server.hpp"
#include "sfdm/sfdm_module.hpp"
#include "sfco/sfco_module.hpp"

namespace omega::online::games {

inline constexpr std::int32_t kSflsUs = 21514, kSflsQa = 21513;

inline constexpr bool is_sfls(std::int32_t app) {
    return app == kSflsUs || app == kSflsQa;
}

inline constexpr bool is_psp_syphon(std::int32_t app) {
    return is_sfco(app) || is_sfls(app) || is_sfdm(app);
}

inline constexpr bool is_psp_syphon_game(std::string_view game_id) {
    return game_id == "sfco" || game_id == "sfls" || game_id == "sfdm";
}

inline ServerConfig::GameModuleConfig make_sfls_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "sfls";
    m.name = "Syphon Filter: Logan's Shadow";
    m.platform_family = "PSP";
    m.status = "online";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {kSflsUs, kSflsQa};
    m.regions_label = "US (21514), QA (21513)";
    return m;
}

}  // namespace omega::online::games
