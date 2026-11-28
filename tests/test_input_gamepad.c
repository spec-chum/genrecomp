/*
 * Gamepad mapping, hot-plug and headless behaviour, driven through SDL's virtual game controller (no hardware,
 * no window). Runs the production recomp_input_update() and reads the Player 1 mask back through the public
 * recomp_input_read_pad(). Keyboard state is not injected here: the keyboard path is unchanged code and only the
 * scripted-press OR is checked alongside the pad.
 */
#include <genrecomp/input.h>
#include <genrecomp/io.h>
#include <genrecomp/platform.h>

#define SDL_MAIN_HANDLED
#include <SDL.h>
#include <stdio.h>
#include <string.h>

/* Keep the real input path and SDL virtual devices, but exclude physical controllers
 * from this test's selection so a connected pad cannot take Player 1. The test's
 * input symbols take precedence over the input object in the genrecomp archive. */
static SDL_bool test_is_game_controller(int index)
{
    return SDL_JoystickIsVirtual(index) && SDL_IsGameController(index);
}
#define SDL_IsGameController test_is_game_controller
#include "../src/input.c"
#undef SDL_IsGameController

static int failures;
#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                                     \
            failures++;                                                                                                \
        }                                                                                                              \
    } while (0)

static SDL_Joystick *s_joy;
static int s_index = -1;

static int attach(void)
{
    SDL_VirtualJoystickDesc desc;
    SDL_zero(desc);
    desc.version = SDL_VIRTUAL_JOYSTICK_DESC_VERSION;
    desc.type = SDL_JOYSTICK_TYPE_GAMECONTROLLER;
    desc.naxes = 6;
    desc.nbuttons = 15;
    desc.nhats = 0;
    desc.name = "genrecomp test pad";
    int idx = SDL_JoystickAttachVirtualEx(&desc);
    if (idx < 0)
    {
        printf("SKIP-FAIL: SDL virtual joystick unavailable: %s\n", SDL_GetError());
        return -1;
    }
    /* Explicit mapping so the test does not depend on SDL's built-in virtual layout. */
    char guid[64], map[512];
    SDL_JoystickGetGUIDString(SDL_JoystickGetDeviceGUID(idx), guid, sizeof guid);
    snprintf(map, sizeof map,
             "%s,genrecomp test pad,a:b0,b:b1,x:b2,y:b3,back:b4,guide:b5,start:b6,leftstick:b7,rightstick:b8,"
             "leftshoulder:b9,rightshoulder:b10,dpup:b11,dpdown:b12,dpleft:b13,dpright:b14,leftx:a0,lefty:a1,rightx:a2,"
             "righty:a3,"
             "lefttrigger:a4,righttrigger:a5",
             guid);
    SDL_GameControllerAddMapping(map);
    s_joy = SDL_JoystickOpen(idx);
    s_index = idx;
    return s_joy ? 0 : -1;
}
static int index_of(SDL_Joystick *j)
{
    for (int i = 0; i < SDL_NumJoysticks(); i++)
        if (SDL_JoystickGetDeviceInstanceID(i) == SDL_JoystickInstanceID(j))
            return i;
    return -1;
}
static void detach(void)
{
    if (s_joy)
        SDL_JoystickClose(s_joy);
    s_joy = NULL;
    SDL_JoystickDetachVirtual(s_index);
}
static void press(int b, int on)
{
    SDL_JoystickSetVirtualButton(s_joy, b, on ? 1 : 0);
}
static void axis(int a, int v)
{
    SDL_JoystickSetVirtualAxis(s_joy, a, (Sint16)v);
}
static unsigned mask(void)
{
    SDL_PumpEvents();
    SDL_JoystickUpdate();
    recomp_input_update();
    return recomp_input_read_pad(0);
}
static void clear_all(void)
{
    for (int b = 0; b < 15; b++)
        press(b, 0);
    for (int a = 0; a < 6; a++)
        axis(a, 0);
}

enum
{
    A = 0,
    B = 1,
    X = 2,
    Y = 3,
    BACK = 4,
    GUIDE = 5,
    START = 6,
    LSTICK = 7,
    RSTICK = 8,
    LSH = 9,
    RSH = 10,
    DUP = 11,
    DDOWN = 12,
    DLEFT = 13,
    DRIGHT = 14
};

int main(void)
{
    SDL_SetHint(SDL_HINT_JOYSTICK_ALLOW_BACKGROUND_EVENTS, "1");
    if (SDL_Init(SDL_INIT_GAMECONTROLLER) < 0)
    {
        printf("SDL_Init failed: %s\n", SDL_GetError());
        return 1;
    }

    /* No pad yet: nothing pressed, and updating must be harmless. */
    CHECK(mask() == 0);

    /* Plugged in after the first update. */
    if (attach())
        return 1;
    CHECK(mask() == 0);

    /* Face buttons by position: west(X)=A, south(A)=B, east(B)=C; north(Y) and the rest unmapped; Start=Start. */
    press(X, 1);
    CHECK(mask() == GEN_BTN_A);
    press(X, 0);
    press(A, 1);
    CHECK(mask() == GEN_BTN_B);
    press(A, 0);
    press(B, 1);
    CHECK(mask() == GEN_BTN_C);
    press(B, 0);
    press(START, 1);
    CHECK(mask() == GEN_BTN_START);
    press(START, 0);
    press(Y, 1);
    press(BACK, 1);
    press(GUIDE, 1);
    press(LSH, 1);
    press(RSH, 1);
    press(LSTICK, 1);
    press(RSTICK, 1);
    CHECK(mask() == 0);
    clear_all();
    CHECK(mask() == 0);
    press(A, 1);
    press(B, 1);
    press(X, 1);
    CHECK(mask() == (GEN_BTN_A | GEN_BTN_B | GEN_BTN_C));
    clear_all();

    /* D-pad. */
    press(DUP, 1);
    CHECK(mask() == GEN_BTN_UP);
    press(DUP, 0);
    press(DDOWN, 1);
    CHECK(mask() == GEN_BTN_DOWN);
    press(DDOWN, 0);
    press(DLEFT, 1);
    CHECK(mask() == GEN_BTN_LEFT);
    press(DLEFT, 0);
    press(DRIGHT, 1);
    CHECK(mask() == GEN_BTN_RIGHT);
    press(DRIGHT, 0);
    CHECK(mask() == 0);

    /* Left stick: dead zone, engage, hysteresis, release, both axes, diagonals, up = negative Y. */
    axis(0, 8000);
    CHECK(mask() == 0); /* inside the dead zone */
    axis(0, 17000);
    CHECK(mask() == GEN_BTN_RIGHT); /* engaged */
    axis(0, 12000);
    CHECK(mask() == GEN_BTN_RIGHT); /* between on/off thresholds: stays */
    axis(0, 8000);
    CHECK(mask() == 0); /* released */
    axis(0, -20000);
    CHECK(mask() == GEN_BTN_LEFT);
    axis(0, 0);
    CHECK(mask() == 0);
    axis(1, -20000);
    CHECK(mask() == GEN_BTN_UP);
    axis(1, 20000);
    CHECK(mask() == GEN_BTN_DOWN);
    axis(0, 30000);
    CHECK(mask() == (GEN_BTN_DOWN | GEN_BTN_RIGHT));
    axis(1, -30000);
    CHECK(mask() == (GEN_BTN_UP | GEN_BTN_RIGHT));
    axis(0, -30000);
    axis(1, 30000);
    CHECK(mask() == (GEN_BTN_DOWN | GEN_BTN_LEFT));
    axis(0, 32767);
    axis(1, 0);
    axis(2, 32767);
    axis(3, 32767); /* right stick and triggers do nothing */
    axis(4, 32767);
    axis(5, 32767);
    CHECK(mask() == GEN_BTN_RIGHT);
    clear_all();
    CHECK(mask() == 0);

    /* Pad and the existing OR with scripted presses (as the keyboard is OR-ed): same mask, no format change. */
    char *args[] = {(char *)"test", (char *)"--press", (char *)"0:UP:100000", NULL};
    int argc = 3;
    platform_parse_args(argc, args);
    press(A, 1);
    CHECK(mask() == (GEN_BTN_UP | GEN_BTN_B));
    clear_all();

    /* Unplug while a button and the stick are held: no stuck input, and the mask drops straight away. */
    press(X, 1);
    press(DLEFT, 1);
    axis(0, 30000);
    CHECK(mask() == (GEN_BTN_UP | GEN_BTN_A | GEN_BTN_LEFT | GEN_BTN_RIGHT));
    detach();
    CHECK(mask() == GEN_BTN_UP); /* only the scripted press remains */
    CHECK(mask() == GEN_BTN_UP);

    /* Re-plug: starts clean (stick latch cleared), then works again. */
    if (attach())
        return 1;
    CHECK(mask() == GEN_BTN_UP);
    press(B, 1);
    CHECK(mask() == (GEN_BTN_UP | GEN_BTN_C));
    press(B, 0);

    /* A second pad is ignored while the first is open; unplugging the first hands over to it on the next update. */
    SDL_Joystick *first = s_joy;
    int first_index = s_index;
    if (attach())
        return 1;
    SDL_Joystick *second = s_joy;
    int second_index = s_index;
    (void)second_index;
    s_joy = first;
    s_index = first_index;
    press(START, 1);
    CHECK(mask() == (GEN_BTN_UP | GEN_BTN_START));
    press(START, 0);
    SDL_JoystickClose(first);
    SDL_JoystickDetachVirtual(first_index);
    s_joy = second;
    s_index = index_of(second);
    CHECK(mask() == GEN_BTN_UP);
    press(A, 1);
    CHECK(mask() == (GEN_BTN_UP | GEN_BTN_B));
    press(A, 0);
    detach();
    CHECK(mask() == GEN_BTN_UP);

    /* Headless: a connected physical pad must be ignored completely (scripted presses are the only input). */
    char *hargs[] = {(char *)"test", (char *)"--headless", NULL};
    platform_parse_args(2, hargs); /* (earlier --press stays active) */
    if (attach())
        return 1;
    press(A, 1);
    press(X, 1);
    press(START, 1);
    press(DDOWN, 1);
    axis(0, 30000);
    CHECK(mask() == GEN_BTN_UP); /* just the scripted press: nothing from the pad */
    detach();

    SDL_Quit();
    if (failures)
    {
        printf("test_input_gamepad: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_input_gamepad: all checks passed\n");
    return 0;
}
