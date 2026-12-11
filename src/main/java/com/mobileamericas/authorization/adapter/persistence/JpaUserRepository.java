package com.mobileamericas.authorization.adapter.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;

import java.util.Optional;

interface JpaUserRepository extends JpaRepository<UserEntity, String> {

    Optional<UserEntity> findByEmail(String email);

    // SQL nativo: last_login_at no está mapeada en UserEntity a propósito -sólo la escribe esto y
    // sólo la lee la gestión de usuarios, por JDBC-.
    @Modifying
    @Query(value = "UPDATE auth_user SET last_login_at = :cuando WHERE LOWER(email) = :email", nativeQuery = true)
    int registrarLogin(@Param("email") String email, @Param("cuando") Instant cuando);
}
