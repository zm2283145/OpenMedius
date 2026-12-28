#pragma once
#include "online_server.hpp"

namespace omega::online::games {

inline constexpr std::int32_t kSfcoUs = 21064, kSfcoEu = 21074;

inline constexpr bool is_sfco(std::int32_t app) {
    return app == kSfcoUs || app == kSfcoEu;
}

inline ServerConfig::GameModuleConfig make_sfco_module() {
    ServerConfig::GameModuleConfig m;
    m.id = "sfco";
    m.name = "Syphon Filter: Combat Ops";
    m.platform_family = "PSP";
    m.status = "maintenance";
    m.pool_mode = "local";
    m.separate_users = true;
    m.app_ids = {kSfcoUs, kSfcoEu};
    m.regions_label = "US (21064), EU (21074)";
    return m;
}

}  // namespace omega::online::games
