package com.mobileamericas.authorization.config;

import com.mobileamericas.authorization.application.usuarios.AdministracionDeUsuarios;
import com.mobileamericas.authorization.application.usuarios.GestionDeUsuarios;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;
import java.util.UUID;

/** Cableado de la gestión de usuarios. La transacción la añade la capa web. */
@Configuration
public class UsuariosConfig {

    @Bean
    GestionDeUsuarios gestionDeUsuarios(AdministracionDeUsuarios repo) {
        return new GestionDeUsuarios(repo, Clock.systemUTC(), UUID::randomUUID);
    }
}
