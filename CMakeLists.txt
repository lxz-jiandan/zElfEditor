cmake_minimum_required(VERSION 3.23)
project(zElfEditor)

set(CMAKE_CXX_STANDARD 14)

add_executable(zElfEditor main.cpp
        zElf.cpp
        zElfHeader.cpp
        zProgramTableElement.cpp
        zElfProgramHeaderTable.cpp
        zSectionTableElement.cpp
        zElfSectionHeaderTable.cpp
        zElfLoader.cpp
        zElfUtils.cpp
        zElfReconstruction.cpp
        zElfReconstructionLayout.cpp
        zElfReconstructionPhdr.cpp
        zElfReconstructionDynamic.cpp
        zLog.cpp
        )
