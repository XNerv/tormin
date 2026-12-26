include_guard(GLOBAL)

function(build_support_set_c99 target)
  set_target_properties(${target} PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED YES)
endfunction()
