# 用于编译Rust库的CMake模块

function(build_rust_library TARGET_NAME CARGO_TOML_DIR)
    find_program(CARGO_EXECUTABLE cargo REQUIRED)
    
    # 获取目标系统信息
    if(WIN32)
        set(RUST_TARGET_TRIPLE "x86_64-pc-windows-msvc")
        set(RUST_LIB_PREFIX "")
        set(RUST_LIB_SUFFIX ".dll.lib")
        set(RUST_DLL_SUFFIX ".dll")
    elseif(APPLE)
        set(RUST_TARGET_TRIPLE "x86_64-apple-darwin")
        set(RUST_LIB_PREFIX "lib")
        set(RUST_LIB_SUFFIX ".dylib")
        set(RUST_DLL_SUFFIX ".dylib")
    else() # Linux
        set(RUST_TARGET_TRIPLE "x86_64-unknown-linux-gnu")
        set(RUST_LIB_PREFIX "lib")
        set(RUST_LIB_SUFFIX ".so")
        set(RUST_DLL_SUFFIX ".so")
    endif()
    
    # 设置Rust库输出路径
    set(CARGO_TARGET_DIR "${CARGO_TOML_DIR}/target")
    set(RUST_LIB_PATH "${CARGO_TARGET_DIR}/release/${RUST_LIB_PREFIX}${TARGET_NAME}${RUST_LIB_SUFFIX}")
    
    # 创建自定义命令来构建Rust库
    add_custom_command(
        OUTPUT ${RUST_LIB_PATH}
        COMMAND ${CARGO_EXECUTABLE} build --release
        WORKING_DIRECTORY ${CARGO_TOML_DIR}
        COMMENT "Building Rust library ${TARGET_NAME}"
        VERBATIM
    )
    
    # 创建导入库目标
    add_custom_target(${TARGET_NAME}_target ALL DEPENDS ${RUST_LIB_PATH})
    
    # 创建导入库
    add_library(${TARGET_NAME} SHARED IMPORTED GLOBAL)
    add_dependencies(${TARGET_NAME} ${TARGET_NAME}_target)
    
    # 设置导入库属性
    set_target_properties(${TARGET_NAME} PROPERTIES
        IMPORTED_LOCATION ${RUST_LIB_PATH}
        IMPORTED_IMPLIB ${RUST_LIB_PATH}
    )
    
    # 复制动态库到输出目录
    if(WIN32)
        set(RUST_DLL_PATH "${CARGO_TARGET_DIR}/release/${TARGET_NAME}${RUST_DLL_SUFFIX}")
        add_custom_command(
            TARGET ${TARGET_NAME}_target POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                ${RUST_DLL_PATH}
                ${CMAKE_BINARY_DIR}
            COMMENT "Copying Rust DLL to output directory"
        )
    endif()
    
    # 导出包含目录
    set(${TARGET_NAME}_INCLUDE_DIRS "${CARGO_TOML_DIR}/include" PARENT_SCOPE)
endfunction()