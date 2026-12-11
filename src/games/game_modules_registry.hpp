#pragma once
#include "sfos/sfos_module.hpp"
#include "sfdm/sfdm_module.hpp"
#include "socom2/socom2_module.hpp"
#include "killzone/killzone_module.hpp"
#include "tmho/tmho_module.hpp"
#include "rcuya/rcuya_module.hpp"

namespace omega::online::games {

inline std::vector<ServerConfig::GameModuleConfig> builtin_game_modules() {
    return {
        make_sfos_module(),
        make_sfdm_module(),
        make_socom2_module(),
        make_killzone_module(),
        make_tmho_module(),
        make_rcuya_module(),
    };
}

}  // namespace omega::online::games
