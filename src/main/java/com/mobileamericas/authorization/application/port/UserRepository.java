package com.mobileamericas.authorization.application.port;

import com.mobileamericas.authorization.domain.User;

import java.time.Instant;
import java.util.Optional;

public interface UserRepository {

    Optional<User> findByEmail(String email);

    /** Apunta en auth_user.last_login_at el momento de un login correcto. */
    void registrarLogin(String email, Instant cuando);
}
