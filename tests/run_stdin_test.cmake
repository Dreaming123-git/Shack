# Run stdin_test with a fixed stdin file (CTest gives tests no stdin).
# Usage: cmake -DEXE=<path> -DIN=<input file> -P run_stdin_test.cmake
if(NOT DEFINED EXE OR NOT DEFINED IN)
    message(FATAL_ERROR "run_stdin_test.cmake needs -DEXE= and -DIN=")
endif()
execute_process(
    COMMAND "${EXE}" stdin
    INPUT_FILE "${IN}"
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err)
message(STATUS "${out}")
if(err)
    message(STATUS "${err}")
endif()
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "stdin_test exited with ${rc}")
endif()
