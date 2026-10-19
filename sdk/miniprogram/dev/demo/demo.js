'use strict';

const yka = require('../../yka-c2.js');
const UPDATE_URL = '';

Page({
  data: {
    input: '',
    result: '',
    error: '',
    loading: false
  },

  onLoad() {
    return yka.ready({updateUrl: UPDATE_URL, autoUpdate: true});
  },

  onInput(event) {
    this.setData({input: event.detail.value});
  },

  async onDecode() {
    const input = this.data.input;
    this.setData({loading: true, error: ''});
    try {
      const rows = input.trim()[0] === '[' ? JSON.parse(input) : await yka.decode(input);
      this.setData({result: JSON.stringify(rows), loading: false});
    } catch (error) {
      this.setData({error: error.message, loading: false});
    }
  }
});
