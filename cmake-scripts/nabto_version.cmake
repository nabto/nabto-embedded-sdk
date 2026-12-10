# Calculate the version from the current git repository.

# This script is copied from/maintained at https://github.com/nabto/nabto-embedded-sdk
# Script version 2026-12-10

# Pick the release tag from the tags pointing at HEAD, given one per line in
# tags, and put it into out_var, or "" if there is none. Only tags of the form
# v<digit>... count. A final release (v5.3.0) is preferred over pre-releases
# (v5.3.0-alpha.0) on the same commit, and among several the highest version
# wins, so the result does not depend on the order git lists the tags in.
function(nabto_version_pick_tag out_var tags)
  string(REPLACE "\n" ";" tags "${tags}")
  set(finals "")
  set(prereleases "")
  foreach(tag IN LISTS tags)
    string(STRIP "${tag}" tag)
    if (tag MATCHES "^v[0-9][0-9.]*$")
      list(APPEND finals "${tag}")
    elseif (tag MATCHES "^v[0-9]")
      list(APPEND prereleases "${tag}")
    endif()
  endforeach()
  if (finals)
    set(candidates ${finals})
  else()
    set(candidates ${prereleases})
  endif()
  set(picked "")
  if (candidates)
    list(SORT candidates COMPARE NATURAL ORDER DESCENDING)
    list(GET candidates 0 picked)
  endif()
  set(${out_var} "${picked}" PARENT_SCOPE)
endfunction()

function(nabto_version version_var error_var)

  find_program(GIT "git")
  if (NOT GIT)
    set(${error_var} "git executable not found" PARENT_SCOPE)
    return()
  endif()

  execute_process(
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMAND git rev-parse --is-inside-work-tree
    RESULT_VARIABLE IS_GIT_REPOSITORY)

  if (NOT IS_GIT_REPOSITORY EQUAL 0)
    set(${error_var} "directory is not a git repository" PARENT_SCOPE)
    return()
  endif()
  # A git repo, generate version and put it into version_var

  execute_process(
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMAND git diff --quiet --exit-code
    RESULT_VARIABLE GIT_DIRTY)
  execute_process(
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMAND git tag --points-at HEAD
    OUTPUT_VARIABLE GIT_TAGS ERROR_QUIET)
  nabto_version_pick_tag(GIT_TAG "${GIT_TAGS}")
  execute_process(
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMAND git rev-parse --abbrev-ref HEAD
    OUTPUT_VARIABLE GIT_BRANCH)
  execute_process(
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMAND git rev-list --count HEAD
    OUTPUT_VARIABLE GIT_COUNT ERROR_QUIET)
  execute_process(
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMAND git rev-parse --short HEAD
    OUTPUT_VARIABLE GIT_HASH ERROR_QUIET)

  if (GIT_DIRTY EQUAL 0)
    set(GIT_DIRTY "")
  else()
    set(GIT_DIRTY ".dirty")
  endif()


  string(STRIP "${GIT_DIRTY}" GIT_DIRTY)
  string(STRIP "${GIT_TAG}" GIT_TAG)
  string(STRIP "${GIT_BRANCH}" GIT_BRANCH)
  string(STRIP "${GIT_COUNT}" GIT_COUNT)
  string(STRIP "${GIT_HASH}" GIT_HASH)

  message("version.cmake variables: GIT_DIRTY ${GIT_DIRTY}, GIT_TAG ${GIT_TAG}, GIT_BRANCH ${GIT_BRANCH}, GIT_COUNT ${GIT_COUNT}, GIT_HASH: ${GIT_HASH}")

  if (GIT_TAG AND NOT GIT_DIRTY)
    # string v4.5.6 -> 4.5.6
    string(SUBSTRING ${GIT_TAG} 1 -1 VERSION)
  else()
    # A feature branch
    set(VERSION "0.0.0-branch.${GIT_BRANCH}.commits.${GIT_COUNT}+${GIT_HASH}${GIT_DIRTY}")
  endif()

  message("Generated the version: ${VERSION} based on the git repository information")
  set(${version_var} ${VERSION} PARENT_SCOPE)
endfunction()
