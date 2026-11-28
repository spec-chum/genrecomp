/*
 * Genesis controller input — keyboard and SDL gamepad mapping.
 *
 * Player 1 gets the keyboard OR-ed with the first recognised SDL game controller. Headless runs ignore both
 * (and with them any physical controller): only scripted presses reach the pad there.
 */

#include "genrecomp/input.h"
#include "genrecomp/io.h"
#include "genrecomp/platform.h"

#include <SDL.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static uint16_t s_pad_state[2];

/* --- SDL game controller (Player 1 only) -------------------------------------------------------------------
 * The first recognised controller is opened lazily and re-scanned every update while none is open, so a pad
 * plugged in after launch is picked up. An unplugged pad is closed on the next update and contributes nothing
 * from then on, so no button can stay held. Left-stick directions use a latch with hysteresis. */
#define STICK_ON 16000 /* ~49% of full deflection to engage a direction */
#define STICK_OFF 9000 /* ~27% to release it: dead zone with hysteresis, no flicker around the threshold */

static SDL_GameController *s_pad;
static bool s_stick_l, s_stick_r, s_stick_u, s_stick_d;

static void pad_drop(const char *why)
{
    if (s_pad)
    {
        fprintf(stderr, "genrecomp: gamepad %s\n", why);
        SDL_GameControllerClose(s_pad);
    }
    s_pad = NULL;
    s_stick_l = s_stick_r = s_stick_u = s_stick_d = false;
}

static void pad_scan(void)
{
    for (int i = 0; i < SDL_NumJoysticks(); i++)
    {
        if (!SDL_IsGameController(i))
            continue;
        SDL_GameController *c = SDL_GameControllerOpen(i);
        if (!c)
            continue;
        s_pad = c;
        fprintf(stderr, "genrecomp: gamepad connected: %s\n",
                SDL_GameControllerName(c) ? SDL_GameControllerName(c) : "(unnamed)");
        return;
    }
}

static void stick_axis(bool *neg_latch, bool *pos_latch, int v)
{
    if (*neg_latch)
    {
        if (v > -STICK_OFF)
            *neg_latch = false;
    }
    else if (v <= -STICK_ON)
    {
        *neg_latch = true;
        *pos_latch = false;
    }
    if (*pos_latch)
    {
        if (v < STICK_OFF)
            *pos_latch = false;
    }
    else if (v >= STICK_ON)
    {
        *pos_latch = true;
        *neg_latch = false;
    }
}

static uint16_t pad_buttons(void)
{
    if (!SDL_WasInit(SDL_INIT_GAMECONTROLLER))
    {
        s_pad = NULL;
        return 0;
    } /* SDL_Quit already closed it */
    if (s_pad && !SDL_GameControllerGetAttached(s_pad))
        pad_drop("disconnected");
    if (!s_pad)
        pad_scan();
    if (!s_pad)
        return 0;

    uint16_t b = 0;
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_DPAD_UP))
        b |= GEN_BTN_UP;
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_DPAD_DOWN))
        b |= GEN_BTN_DOWN;
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_DPAD_LEFT))
        b |= GEN_BTN_LEFT;
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_DPAD_RIGHT))
        b |= GEN_BTN_RIGHT;
    stick_axis(&s_stick_l, &s_stick_r, SDL_GameControllerGetAxis(s_pad, SDL_CONTROLLER_AXIS_LEFTX));
    stick_axis(&s_stick_u, &s_stick_d, SDL_GameControllerGetAxis(s_pad, SDL_CONTROLLER_AXIS_LEFTY)); /* up = negative */
    if (s_stick_l)
        b |= GEN_BTN_LEFT;
    if (s_stick_r)
        b |= GEN_BTN_RIGHT;
    if (s_stick_u)
        b |= GEN_BTN_UP;
    if (s_stick_d)
        b |= GEN_BTN_DOWN;
    /* Face buttons by position, not label: west/south/east = Genesis A/B/C (the Genesis pad's A-B-C row). */
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_X))
        b |= GEN_BTN_A; /* west  */
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_A))
        b |= GEN_BTN_B; /* south */
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_B))
        b |= GEN_BTN_C; /* east  */
    if (SDL_GameControllerGetButton(s_pad, SDL_CONTROLLER_BUTTON_START))
        b |= GEN_BTN_START;
    return b;
}

void recomp_input_update(void)
{
    static const uint8_t no_keys[SDL_NUM_SCANCODES];
    const uint8_t *keys = platform_is_headless() ? no_keys : SDL_GetKeyboardState(NULL);
    uint16_t buttons = 0;

    /* Default keyboard mapping (Player 1) */
    if (keys[SDL_SCANCODE_UP])
        buttons |= GEN_BTN_UP;
    if (keys[SDL_SCANCODE_DOWN])
        buttons |= GEN_BTN_DOWN;
    if (keys[SDL_SCANCODE_LEFT])
        buttons |= GEN_BTN_LEFT;
    if (keys[SDL_SCANCODE_RIGHT])
        buttons |= GEN_BTN_RIGHT;
    if (keys[SDL_SCANCODE_Z])
        buttons |= GEN_BTN_A;
    if (keys[SDL_SCANCODE_X])
        buttons |= GEN_BTN_B;
    if (keys[SDL_SCANCODE_C])
        buttons |= GEN_BTN_C;
    if (keys[SDL_SCANCODE_RETURN])
        buttons |= GEN_BTN_START;
    if (keys[SDL_SCANCODE_A])
        buttons |= GEN_BTN_X;
    if (keys[SDL_SCANCODE_S])
        buttons |= GEN_BTN_Y;
    if (keys[SDL_SCANCODE_D])
        buttons |= GEN_BTN_Z;

    if (!platform_is_headless())
        buttons |= pad_buttons(); /* headless ignores physical controllers */
    buttons |= platform_scripted_buttons();
    s_pad_state[0] = buttons;
    s_pad_state[1] = 0;

    /* Feed into I/O system */
    io_set_pad_state(0, s_pad_state[0]);
    io_set_pad_state(1, s_pad_state[1]);
}

uint16_t recomp_input_read_pad(int port)
{
    if (port < 0 || port > 1)
        return 0;
    return s_pad_state[port];
}
