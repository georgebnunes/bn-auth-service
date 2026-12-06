package com.github.grglucastr.bnauthservice;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import static org.junit.jupiter.api.Assertions.assertTrue;

class ApplicationEntryPointTest {

    // The jar launcher used by the Docker image calls main(String[]) without creating an Application first. An instance
    // main works from the IDE and from spring-boot:run, but fails there with a NullPointerException.
    @Test
    void mainMethodCanBeCalledByTheJarLauncher() throws Exception {
        Method main = Application.class.getDeclaredMethod("main", String[].class);

        assertTrue(Modifier.isPublic(main.getModifiers()));
        assertTrue(Modifier.isStatic(main.getModifiers()));
    }
}
