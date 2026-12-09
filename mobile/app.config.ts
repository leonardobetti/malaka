import type { ExpoConfig, ConfigContext } from 'expo/config';

export default ({ config }: ConfigContext): ExpoConfig => ({
  ...config,
  name: 'Malaka',
  slug: 'malaka',
  version: '0.2.0',
  orientation: 'portrait',
  icon: './assets/icon.png',
  userInterfaceStyle: 'automatic',
  newArchEnabled: true,
  splash: {
    image: './assets/adaptive-icon.png',
    resizeMode: 'contain',
    backgroundColor: '#0B0D11',
  },
  android: {
    package: 'dev.malaka.app',
    versionCode: 2,
    adaptiveIcon: {
      foregroundImage: './assets/adaptive-icon.png',
      backgroundColor: '#0B0D11',
    },
    allowBackup: false,
  },
  plugins: ['./plugins/withMalakaAndroid.js'],
});
