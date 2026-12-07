package com.witness.backend;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;

/** Verifies that functional packages remain valid Spring Modulith modules. */
class ModuleStructureTests {

    @Test
    void moduleDependenciesAreAcyclicAndRespectModuleApis() {
        ApplicationModules.of(BackendApplication.class).verify();
    }
}
