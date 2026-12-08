/*
 * Copyright 2016 - 2024 Anton Tananaev (anton@traccar.org)
 * Copyright 2017 - 2018 Andrey Kunitsyn (andrey@traccar.org)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.traccar.notificators;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.traccar.config.Config;
import org.traccar.helper.WebHelper;
import org.traccar.mail.MailManager;
import org.traccar.model.Device;
import org.traccar.model.Event;
import org.traccar.model.Position;
import org.traccar.model.User;
import org.traccar.notification.MessageException;
import org.traccar.notification.NotificationFormatter;
import org.traccar.notification.NotificationMessage;
import org.traccar.session.cache.CacheManager;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.Entity;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

@Singleton
public class NotificatorMail extends Notificator {

    private static final Logger LOGGER = LoggerFactory.getLogger(NotificatorMail.class);

    private final MailManager mailManager;
    private final Client client;
    private final CacheManager cacheManager;
    private final String url;
    private final String secret;

    @Inject
    public NotificatorMail(
            Config config, MailManager mailManager, NotificationFormatter notificationFormatter,
            Client client, CacheManager cacheManager) {
        super(notificationFormatter);
        this.mailManager = mailManager;
        this.client = client;
        this.cacheManager = cacheManager;
        this.url = trimmed(config.getString("notificator.mail.url"));
        this.secret = trimmed(config.getString("notificator.mail.secret"));
    }

    private static String trimmed(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static boolean isMuted(Device device) {
        if (device == null) {
            return false;
        }
        String raw = trimmed(device.getString("app.alertsMutedUntil"));
        if (raw == null) {
            return false;
        }
        if ("manual".equals(raw)) {
            return true;
        }
        try {
            return OffsetDateTime.parse(raw).toInstant().isAfter(Instant.now());
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    private CompletableFuture<Void> sendDirect(User user, NotificationMessage message, Device device) {
        if (isMuted(device)) {
            return CompletableFuture.completedFuture(null);
        }
        return mailManager.sendMessage(user, false, message.subject(), message.body());
    }

    @Override
    public CompletableFuture<Void> sendAsync(User user, NotificationMessage message, Event event, Position position) {
        if (event == null) {
            return mailManager.sendMessage(user, false, message.subject(), message.body());
        }
        Device device = cacheManager.getObject(Device.class, event.getDeviceId());
        if (url == null || secret == null) {
            return sendDirect(user, message, device);
        }

        Map<String, Object> alert = new HashMap<>();
        alert.put("userId", user.getId());
        alert.put("userEmail", user.getEmail());
        alert.put("userName", user.getName());
        alert.put("eventId", event.getId());
        alert.put("eventType", event.getType());
        if (event.getEventTime() != null) {
            alert.put("eventTime", event.getEventTime().getTime());
        }
        alert.put("deviceId", event.getDeviceId());
        alert.put("deviceName", device != null ? device.getName() : null);
        alert.put("mutedUntil", device != null ? device.getString("app.alertsMutedUntil") : null);
        alert.put("alarm", event.getString(Position.KEY_ALARM));
        alert.put("subject", message.subject());
        alert.put("digest", message.digest());
        if (event.hasAttribute("speed")) {
            alert.put("speed", event.getDouble("speed"));
        } else if (position != null) {
            alert.put("speed", position.getSpeed());
        }
        if (event.hasAttribute("speedLimit")) {
            alert.put("speedLimit", event.getDouble("speedLimit"));
        }
        if (position != null) {
            alert.put("address", position.getAddress());
        }

        var request = client.target(url).request().header("X-Alerts-Secret", secret);
        return WebHelper.post(request, Entity.json(alert), response -> {
            if (response.getStatus() / 100 != 2) {
                String body = response.readEntity(String.class);
                if (body != null && body.length() > 300) {
                    body = body.substring(0, 300);
                }
                throw new MessageException("rastreo-api mail answered " + response.getStatus() + ": " + body);
            }
        }).exceptionallyCompose(err -> {
            LOGGER.warn("Alert mail forward failed, falling back to direct SMTP", err);
            return sendDirect(user, message, device);
        });
    }

}
