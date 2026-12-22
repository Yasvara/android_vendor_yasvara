#
# SPDX-FileCopyrightText: The Yasvara Project
# SPDX-License-Identifier: GPL-3.0-or-later
#
# native root (Akar). First-class Yasvara feature enabled across all build
# variants (user, userdebug, eng).
#

PRODUCT_PACKAGES += \
    yasvara_rootd \
    yasvara_su \
    yasvara_su_xbin_link \
    libyasvara_zygisk \
    yasvara_zygisk_companion
