'use strict';

// How large a picture the built-in decoders take on. The size in a header costs
// a sender nothing to write and the reader four bytes a pixel, all of it decoded
// on the thread that also runs the connection. A larger picture is left to
// ffmpeg or an image library, where there is one.

const MAX_PIXELS     = 40 * 1000 * 1000;
const MAX_GIF_PIXELS = 16 * 1000 * 1000;

function fits(width, height, max) {
  return width > 0 && height > 0 && width * height <= (max || MAX_PIXELS);
}

module.exports = { MAX_PIXELS, MAX_GIF_PIXELS, fits };
