package com.github.grglucastr.bnauthservice.repository;

import com.github.grglucastr.bnauthservice.entity.User;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Testcontainers
class UserRepositoryTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18.1");

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private EntityManager entityManager;

    @Test
    void assignsAUniqueUuidOnPersistAndFindsTheUserByIt() {
        User first = userRepository.saveAndFlush(user("alice"));
        User second = userRepository.saveAndFlush(user("carol"));

        assertNotNull(first.getUuid());
        assertNotEquals(first.getUuid(), second.getUuid());
        assertEquals("alice", userRepository.findByUuid(first.getUuid()).orElseThrow().getUsername());
    }

    @Test
    void findsLegacyUsersThatHaveNoUuidYet() {
        entityManager.createNativeQuery("""
                insert into users (username, password, email, created_at, enabled)
                values ('legacy', 'x', 'legacy@example.com', now(), true)""").executeUpdate();

        assertEquals(1, userRepository.findByUuidIsNull().size());
    }

    private static User user(String name) {
        return User.builder().username(name).password("pass123").email(name + "@example.com").build();
    }
}
