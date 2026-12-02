#ifdef _WIN32
#	error "platform/posix/keyboard.cc must not be built on Windows"
#endif

#include "platform.h"

#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace platform {
namespace {
	// restores the terminal settings changed by read_key()
	termios original_terminal;
	bool	terminal_raw = false;

	void restore_terminal()
	{
		if (terminal_raw)
			tcsetattr(STDIN_FILENO, TCSANOW, &original_terminal);
	}

	void enter_raw_terminal()
	{
		if (terminal_raw || !isatty(STDIN_FILENO) || tcgetattr(STDIN_FILENO, &original_terminal) != 0)
			return;
		termios raw = original_terminal;
		// keeps ISIG so Ctrl+C still stops the application
		raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
		// Enter arrives as a carriage return and Ctrl+S/Ctrl+Q reach the application instead of pausing the output
		raw.c_iflag &= static_cast<tcflag_t>(~(ICRNL | IXON));
		raw.c_cc[VMIN]	= 0;
		raw.c_cc[VTIME] = 0;
		if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0)
			return;
		terminal_raw = true;
		std::atexit(restore_terminal);
	}

	int read_byte()
	{
		unsigned char value = 0;
		return read(STDIN_FILENO, &value, 1) == 1 ? value : -1;
	}

	/// Maps a platform::key code to a Linux input event code, or -1 when unsupported.
	int to_input_code(int code)
	{
		static const int letters[26] = {KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_F, KEY_G, KEY_H, KEY_I, KEY_J, KEY_K, KEY_L, KEY_M,
										KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R, KEY_S, KEY_T, KEY_U, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z};
		static const int digits[10]	 = {KEY_0, KEY_1, KEY_2, KEY_3, KEY_4, KEY_5, KEY_6, KEY_7, KEY_8, KEY_9};
		static const int function_keys[12] =
			{KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5, KEY_F6, KEY_F7, KEY_F8, KEY_F9, KEY_F10, KEY_F11, KEY_F12};
		if (code >= 'A' && code <= 'Z')
			return letters[code - 'A'];
		if (code >= '0' && code <= '9')
			return digits[code - '0'];
		if (code >= 0x70 && code <= 0x7B)
			return function_keys[code - 0x70];
		switch (code)
		{
			case key::backspace:
				return KEY_BACKSPACE;
			case key::tab:
				return KEY_TAB;
			case key::space:
				return KEY_SPACE;
			case key::page_up:
				return KEY_PAGEUP;
			case key::page_down:
				return KEY_PAGEDOWN;
			case key::left:
				return KEY_LEFT;
			case key::up:
				return KEY_UP;
			case key::right:
				return KEY_RIGHT;
			case key::down:
				return KEY_DOWN;
		}
		return -1;
	}

	/// Test hook: when LAGSW_TEST_KEYS names a file, the whitespace-separated key names in it (a, x, 1, space, shift, ctrl, alt)
	/// are reported as held instead of reading the keyboards. This lets automated tests drive activation without input devices.
	bool test_key_held(const char* path, int code)
	{
		std::ifstream file(path);
		std::string	  name;
		while (file >> name)
		{
			int held = -1;
			if (name == "space")
				held = key::space;
			else if (name == "shift")
				held = key::shift;
			else if (name == "ctrl")
				held = key::ctrl;
			else if (name == "alt")
				held = key::alt;
			else if (name == "tab")
				held = key::tab;
			else if (name.size() == 1)
				held = std::toupper(static_cast<unsigned char>(name[0]));
			if (held == code)
				return true;
		}
		return false;
	}

	/// Reads key state straight from the evdev keyboards, so keys are seen regardless of terminal focus.
	class KeyboardState
	{
	public:
		~KeyboardState()
		{
			for (const Device& device : devices_)
				close(device.descriptor);
		}

		bool held(int code)
		{
			if (const char* test_keys = std::getenv("LAGSW_TEST_KEYS"))
				return test_key_held(test_keys, code);
			std::lock_guard<std::mutex> lock(mutex_);
			refresh();
			bool result = false;
			switch (code)
			{
				case key::shift:
					result = any(KEY_LEFTSHIFT) || any(KEY_RIGHTSHIFT);
					break;
				case key::ctrl:
					result = any(KEY_LEFTCTRL) || any(KEY_RIGHTCTRL);
					break;
				case key::alt:
					result = any(KEY_LEFTALT) || any(KEY_RIGHTALT);
					break;
				default:
					const int input_code = to_input_code(code);
					result				 = input_code >= 0 && any(input_code);
			}
			return result;
		}

	private:
		static constexpr size_t kBitmapBytes = KEY_MAX / 8 + 1;
		using Bitmap						 = unsigned char[kBitmapBytes];

		struct Device
		{
			std::string path;
			int			descriptor;
		};

		void open_devices()
		{
			DIR* directory = opendir("/dev/input");
			if (!directory)
				return;
			while (const dirent* entry = readdir(directory))
			{
				if (std::strncmp(entry->d_name, "event", 5) != 0)
					continue;
				const std::string path = std::string("/dev/input/") + entry->d_name;
				bool			  already_open = false;
				for (const Device& device : devices_)
					if (device.path == path)
					{
						already_open = true;
						break;
					}
				if (already_open)
					continue;
				const int descriptor = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
				if (descriptor < 0)
					continue;
				Bitmap bits = {};
				// only devices that report key events can be keyboards
				if (ioctl(descriptor, EVIOCGBIT(EV_KEY, sizeof(bits)), bits) < 0 || !test(bits, KEY_A))
				{
					close(descriptor);
					continue;
				}
				devices_.push_back({path, descriptor});
			}
			closedir(directory);
		}

		static bool test(const unsigned char* bits, int code) { return (bits[code / 8] >> (code % 8)) & 1; }

		void refresh()
		{
			const auto now = std::chrono::steady_clock::now();
			// callers poll several keys per tick, so one snapshot is shared for a few milliseconds
			if (now - last_snapshot_ >= std::chrono::milliseconds(3))
			{
				last_snapshot_ = now;
				snapshots_.clear();
				for (size_t index = 0; index < devices_.size();)
				{
					snapshots_.emplace_back();
					if (ioctl(devices_[index].descriptor, EVIOCGKEY(sizeof(Bitmap)), snapshots_.back().data()) < 0)
					{
						close(devices_[index].descriptor);
						devices_.erase(devices_.begin() + index);
						snapshots_.pop_back();
						continue;
					}
					++index;
				}
			}
			// Periodic scans discover keyboards connected after startup; failed descriptors above are dropped so a
			// reconnected device at the same path can be reopened.
			if (now - last_scan_ >= std::chrono::seconds(5))
			{
				last_scan_ = now;
				open_devices();
			}
		}

		bool any(int input_code) const
		{
			for (const auto& snapshot : snapshots_)
				if (test(snapshot.data(), input_code))
					return true;
			return false;
		}

		std::mutex											 mutex_;
		std::vector<Device>									 devices_;
		std::vector<std::array<unsigned char, kBitmapBytes>> snapshots_;
		std::chrono::steady_clock::time_point				 last_scan_		= {};
		std::chrono::steady_clock::time_point				 last_snapshot_ = {};
	};
}  // namespace

std::atomic<bool> g_terminate_requested{false};

extern "C" void on_terminate_signal(int)
{
	g_terminate_requested.store(true);
}

// SIGTERM/SIGHUP are treated like the quit key so the capture backend can remove its rules on a normal exit.
void ignore_interrupt()
{
	std::signal(SIGINT, SIG_IGN);
	std::signal(SIGTERM, on_terminate_signal);
	std::signal(SIGHUP, on_terminate_signal);
}

int read_key()
{
	if (g_terminate_requested.load())
		return 'q';
	enter_raw_terminal();
	// The caller loops on this without sleeping; waiting for input here keeps it from spinning a core while still
	// polling held keys about once a millisecond.
	pollfd input = {STDIN_FILENO, POLLIN, 0};
	if (poll(&input, 1, 1) <= 0)
		return key::none;
	const int value = read_byte();
	if (value < 0)
	{
		// Readable but empty means stdin is closed or redirected, which would otherwise make poll() return at once forever.
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
		return key::none;
	}
	if (value == 127)
		return key::backspace;
	if (value != 0x1B)
		return value;
	if (read_byte() != '[')
		return key::none;
	switch (read_byte())
	{
		case 'A':
			return key::up;
		case 'B':
			return key::down;
		case 'D':
			return key::left;
		case 'C':
			return key::right;
		case '5':
			read_byte();  // trailing '~'
			return key::page_up;
		case '6':
			read_byte();  // trailing '~'
			return key::page_down;
	}
	return key::none;
}

int read_edit_key()
{
	if (g_terminate_requested.load())
		return edit_key::terminate;
	enter_raw_terminal();
	const int value = read_byte();
	if (value < 0)
		return edit_key::none;
	if (value == 127 || value == 8)
		return edit_key::backspace;
	if (value == '\r' || value == '\n')
		return edit_key::enter;
	if (value == '\t')
		return edit_key::tab;
	if (value >= 1 && value <= 26)
		return edit_key::ctrl(static_cast<char>('A' + value - 1));
	if (value != 0x1B)
		return value < 0x20 ? edit_key::none : value;
	const int next = read_byte();
	if (next < 0)
		return edit_key::escape;
	if (next != '[' && next != 'O')
		return edit_key::none;
	const int code = read_byte();
	switch (code)
	{
		case 'A':
			return edit_key::up;
		case 'B':
			return edit_key::down;
		case 'C':
			return edit_key::right;
		case 'D':
			return edit_key::left;
		case 'H':
			return edit_key::home;
		case 'F':
			return edit_key::end;
	}
	if (code >= '1' && code <= '8')
	{
		// the sequences that end in '~'; anything with modifiers (";5~") is swallowed up to its final byte
		int last = read_byte();
		while (last >= 0 && last != '~' && !(last >= 'A' && last <= 'Z'))
			last = read_byte();
		switch (code)
		{
			case '1':
			case '7':
				return edit_key::home;
			case '3':
				return edit_key::del;
			case '4':
			case '8':
				return edit_key::end;
			case '5':
				return edit_key::page_up;
			case '6':
				return edit_key::page_down;
		}
	}
	return edit_key::none;
}

bool is_key_held(int code)
{
	static KeyboardState keyboard;
	return keyboard.held(code);
}

}  // namespace platform
