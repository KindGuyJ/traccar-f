package org.traccar.api.signature;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.traccar.model.RevokedToken;
import org.traccar.storage.Storage;

import java.util.Date;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class TokenManagerTest {

    private Storage storage;
    private TokenManager tokenManager;

    @BeforeEach
    public void setUp() throws Exception {
        var cryptoManager = mock(CryptoManager.class);
        when(cryptoManager.sign(any())).thenAnswer(invocation -> invocation.getArgument(0));
        when(cryptoManager.verify(any())).thenAnswer(invocation -> invocation.getArgument(0));
        storage = mock(Storage.class);
        tokenManager = new TokenManager(new ObjectMapper(), cryptoManager, storage);
    }

    private static long minutesLeft(TokenManager.TokenData data) {
        return TimeUnit.MILLISECONDS.toMinutes(data.getExpiration().getTime() - System.currentTimeMillis());
    }

    @Test
    public void testPasswordTokenExpiresInOneHour() throws Exception {
        String token = tokenManager.generateToken(1, null, TokenPurpose.PASSWORD);
        var data = tokenManager.verifyToken(token, TokenPurpose.PASSWORD);
        assertEquals(TokenPurpose.PASSWORD, data.getPurpose());
        assertTrue(minutesLeft(data) >= 59 && minutesLeft(data) <= 60);

        Date later = new Date(System.currentTimeMillis() + TimeUnit.DAYS.toMillis(30));
        token = tokenManager.generateToken(1, later, TokenPurpose.PASSWORD);
        assertTrue(minutesLeft(tokenManager.decodeToken(token)) <= 60);
    }

    @Test
    public void testOtherTokensKeepDefaultExpiration() throws Exception {
        String token = tokenManager.generateToken(1, null, TokenPurpose.ACCESS);
        assertTrue(minutesLeft(tokenManager.decodeToken(token)) > TimeUnit.DAYS.toMinutes(6));

        token = tokenManager.generateToken(1, null, TokenPurpose.NOTIFICATIONS);
        assertTrue(minutesLeft(tokenManager.decodeToken(token)) > TimeUnit.DAYS.toMinutes(6));
    }

    @Test
    public void testPasswordTokenCannotLogIn() throws Exception {
        String token = tokenManager.generateToken(1, null, TokenPurpose.PASSWORD);
        assertThrows(SecurityException.class, () -> tokenManager.verifyToken(token, TokenPurpose.ACCESS));
    }

    @Test
    public void testRevokeToken() throws Exception {
        tokenManager.revokeToken(42);
        verify(storage).addObject(argThat((RevokedToken object) -> object.getId() == 42), any());
    }

}
