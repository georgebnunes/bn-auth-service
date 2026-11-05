package com.github.grglucastr.bnauthservice.security;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.util.Collection;
import java.util.UUID;

/** Spring Security user that also carries the account's public UUID, which is the JWT {@code sub}. */
public class AuthUserDetails extends User {

    private final UUID uuid;

    public AuthUserDetails(UUID uuid, String username, String password, boolean enabled,
                           Collection<? extends GrantedAuthority> authorities) {
        super(username, password, enabled, true, true, true, authorities);
        this.uuid = uuid;
    }

    public UUID getUuid() {
        return uuid;
    }
}
