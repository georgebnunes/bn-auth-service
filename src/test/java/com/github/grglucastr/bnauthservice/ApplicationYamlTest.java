package com.github.grglucastr.bnauthservice;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.PropertySourcesPlaceholdersResolver;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.io.ClassPathResource;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Reads only application.yaml, so environment variables on the machine running the tests cannot change the result.
 * The values checked are the defaults used inside the docker compose network.
 */
class ApplicationYamlTest {

    @Test
    void redisDefaultsPointToTheRedisContainer() throws Exception {
        var propertySources = new MutablePropertySources();
        new YamlPropertySourceLoader().load("application", new ClassPathResource("application.yaml"))
                .forEach(propertySources::addLast);
        var binder = new Binder(ConfigurationPropertySources.from(propertySources),
                new PropertySourcesPlaceholdersResolver(propertySources));

        // Spring Boot only reads these under spring.data.redis
        assertEquals("redis", binder.bind("spring.data.redis.host", String.class).orElse(null));
        assertEquals(6379, binder.bind("spring.data.redis.port", Integer.class).orElse(null));
    }

    @Test
    void datasourceUrlDefaultsToAValidJdbcUrlOnThePostgresContainer() throws Exception {
        var propertySources = new MutablePropertySources();
        new YamlPropertySourceLoader().load("application", new ClassPathResource("application.yaml"))
                .forEach(propertySources::addLast);
        var binder = new Binder(ConfigurationPropertySources.from(propertySources),
                new PropertySourcesPlaceholdersResolver(propertySources));

        assertEquals("jdbc:postgresql://pgserver:5432/bnauth",
                binder.bind("spring.datasource.url", String.class).orElse(null));
    }
}
